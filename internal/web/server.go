package web

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/Anoop-v-official/cloudcost/internal/config"
	"github.com/Anoop-v-official/cloudcost/internal/engine"
	"github.com/Anoop-v-official/cloudcost/internal/models"
)

//go:embed assets/index.html
var indexHTML []byte

type ServerConfig struct {
	Store         *Store
	SessionSecret string // signs nothing yet; reserved + prod gate in main
	SecureCookies bool   // true behind HTTPS (BASE_URL https)
	PrincipalARN  string // CloudCost server identity customers trust
	// Injectable for tests; nil uses real AWS.
	ValidateConnection func(ctx context.Context, conn Connection) (accountID string, err error)
	RunScan            func(ctx context.Context, conn Connection) (*models.ScanReport, error)
}

type Server struct {
	cfg ServerConfig
	mux *http.ServeMux
}

func NewServer(cfg ServerConfig) *Server {
	s := &Server{cfg: cfg, mux: http.NewServeMux()}
	s.routes()
	return s
}

func (s *Server) Handler() http.Handler {
	return securityHeaders(s.mux)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /", s.handleIndex)
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	s.mux.HandleFunc("POST /api/signup", s.handleSignup)
	s.mux.HandleFunc("POST /api/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/logout", s.auth(s.csrf(s.handleLogout)))
	s.mux.HandleFunc("GET /api/me", s.auth(s.handleMe))
	s.mux.HandleFunc("GET /api/connection", s.auth(s.handleGetConnection))
	s.mux.HandleFunc("POST /api/connection", s.auth(s.csrf(s.handleSaveConnection)))
	s.mux.HandleFunc("POST /api/connection/validate", s.auth(s.csrf(s.handleValidateConnection)))
	s.mux.HandleFunc("GET /api/connection/policy.json", s.auth(s.handlePolicyDownload))
	s.mux.HandleFunc("GET /api/connection/cloudformation.yaml", s.auth(s.handleCFNDownload))
	s.mux.HandleFunc("POST /api/scans", s.auth(s.csrf(s.handleCreateScan)))
	s.mux.HandleFunc("GET /api/scans", s.auth(s.handleListScans))
	s.mux.HandleFunc("GET /api/scans/{id}", s.auth(s.handleGetScan))
	s.mux.HandleFunc("GET /api/dashboard", s.auth(s.handleDashboard))
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(indexHTML)
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decodeJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

type ctxKey string

const (
	ctxUser    ctxKey = "user"
	ctxSession ctxKey = "session"
)

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("cloudcost_session")
		if err != nil || cookie.Value == "" {
			writeErr(w, http.StatusUnauthorized, "not signed in")
			return
		}
		hash := tokenHash(cookie.Value)
		var sess *session
		s.cfg.Store.mu.Lock()
		for i := range s.cfg.Store.data.Sessions {
			cand := &s.cfg.Store.data.Sessions[i]
			if subtle.ConstantTimeCompare([]byte(cand.TokenHash), []byte(hash)) == 1 && time.Now().Before(cand.ExpiresAt) {
				cp := *cand
				sess = &cp
			}
		}
		s.cfg.Store.mu.Unlock()
		if sess == nil {
			writeErr(w, http.StatusUnauthorized, "session expired")
			return
		}
		user, ok := s.cfg.Store.userByID(sess.UserID)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "session expired")
			return
		}
		ctx := context.WithValue(r.Context(), ctxUser, user)
		ctx = context.WithValue(ctx, ctxSession, *sess)
		next(w, r.WithContext(ctx))
	}
}

// csrf requires the per-session token in X-CSRF-Token for state changes.
// Combined with SameSite=Lax cookies this blocks cross-site form posts.
func (s *Server) csrf(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess := r.Context().Value(ctxSession).(session)
		got := r.Header.Get("X-CSRF-Token")
		if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(sess.CSRFToken)) != 1 {
			writeErr(w, http.StatusForbidden, "invalid CSRF token")
			return
		}
		next(w, r)
	}
}

func currentUser(r *http.Request) User { return r.Context().Value(ctxUser).(User) }

func (s *Server) startSession(w http.ResponseWriter, userID string) (csrf string, err error) {
	token, err := randomToken(32)
	if err != nil {
		return "", err
	}
	csrf, err = randomToken(32)
	if err != nil {
		return "", err
	}
	err = s.cfg.Store.mutate(func(d *dbData) error {
		// Prune expired sessions opportunistically.
		now := time.Now()
		kept := d.Sessions[:0]
		for _, sess := range d.Sessions {
			if now.Before(sess.ExpiresAt) {
				kept = append(kept, sess)
			}
		}
		d.Sessions = append(kept, session{
			TokenHash: tokenHash(token), UserID: userID, CSRFToken: csrf,
			ExpiresAt: now.Add(7 * 24 * time.Hour),
		})
		return nil
	})
	if err != nil {
		return "", err
	}
	http.SetCookie(w, &http.Cookie{
		Name: "cloudcost_session", Value: token, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: s.cfg.SecureCookies, MaxAge: 7 * 24 * 3600,
	})
	return csrf, nil
}

// ---- auth handlers ----

var emailRe = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)

type credentialsRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

func (s *Server) handleSignup(w http.ResponseWriter, r *http.Request) {
	var req credentialsRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	if !emailRe.MatchString(req.Email) {
		writeErr(w, http.StatusBadRequest, "enter a valid email")
		return
	}
	if len(req.Password) < 10 {
		writeErr(w, http.StatusBadRequest, "password must be at least 10 characters")
		return
	}
	if _, exists := s.cfg.Store.userByEmail(req.Email); exists {
		writeErr(w, http.StatusConflict, "account already exists — sign in")
		return
	}
	hash, err := hashPassword(req.Password)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not create account")
		return
	}
	id, _ := randomToken(16)
	user := User{ID: id, Email: req.Email, PasswordHash: hash, CreatedAt: time.Now()}
	extID, err := newExternalID()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not create account")
		return
	}
	connID, _ := randomToken(16)
	err = s.cfg.Store.mutate(func(d *dbData) error {
		for _, u := range d.Users {
			if u.Email == req.Email {
				return errors.New("exists")
			}
		}
		d.Users = append(d.Users, user)
		// Pre-create the connection so the ExternalId is stable from day one.
		d.Connections = append(d.Connections, Connection{
			ID: connID, UserID: user.ID, ExternalID: extID, Region: "ap-south-1",
			CreatedAt: time.Now(), UpdatedAt: time.Now(),
		})
		return nil
	})
	if err != nil {
		writeErr(w, http.StatusConflict, "account already exists — sign in")
		return
	}
	csrf, err := s.startSession(w, user.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not start session")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"email": user.Email, "csrf_token": csrf})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req credentialsRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	user, ok := s.cfg.Store.userByEmail(req.Email)
	if !ok || !verifyPassword(req.Password, user.PasswordHash) {
		writeErr(w, http.StatusUnauthorized, "wrong email or password")
		return
	}
	csrf, err := s.startSession(w, user.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not start session")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"email": user.Email, "csrf_token": csrf})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	sess := r.Context().Value(ctxSession).(session)
	_ = s.cfg.Store.mutate(func(d *dbData) error {
		kept := d.Sessions[:0]
		for _, x := range d.Sessions {
			if x.TokenHash != sess.TokenHash {
				kept = append(kept, x)
			}
		}
		d.Sessions = kept
		return nil
	})
	http.SetCookie(w, &http.Cookie{Name: "cloudcost_session", Value: "", Path: "/", HttpOnly: true, MaxAge: -1})
	writeJSON(w, http.StatusOK, map[string]string{"status": "signed out"})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	sess := r.Context().Value(ctxSession).(session)
	writeJSON(w, http.StatusOK, map[string]any{"email": user.Email, "csrf_token": sess.CSRFToken})
}

// ---- connection handlers ----

func (s *Server) handleGetConnection(w http.ResponseWriter, r *http.Request) {
	conn, ok := s.cfg.Store.connectionForUser(currentUser(r).ID)
	if !ok {
		writeErr(w, http.StatusNotFound, "no connection")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"connection": conn, "principal_arn": s.cfg.PrincipalARN,
	})
}

var roleARNRe = regexp.MustCompile(`^arn:aws[a-z-]*:iam::\d{12}:role/[\w+=,.@/-]+$`)

type saveConnectionRequest struct {
	RoleARN    string `json:"role_arn"`
	Region     string `json:"region"`
	AllRegions bool   `json:"all_regions"`
}

func (s *Server) handleSaveConnection(w http.ResponseWriter, r *http.Request) {
	var req saveConnectionRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request")
		return
	}
	req.RoleARN = strings.TrimSpace(req.RoleARN)
	if req.RoleARN != "" && !roleARNRe.MatchString(req.RoleARN) {
		writeErr(w, http.StatusBadRequest, "role ARN must look like arn:aws:iam::123456789012:role/CloudCostReadOnly")
		return
	}
	if req.Region == "" {
		req.Region = "ap-south-1"
	}
	user := currentUser(r)
	var updated Connection
	err := s.cfg.Store.mutate(func(d *dbData) error {
		for i := range d.Connections {
			if d.Connections[i].UserID == user.ID {
				if d.Connections[i].RoleARN != req.RoleARN {
					d.Connections[i].Verified = false
					d.Connections[i].AccountID = ""
				}
				d.Connections[i].RoleARN = req.RoleARN
				d.Connections[i].Region = req.Region
				d.Connections[i].AllRegions = req.AllRegions
				d.Connections[i].UpdatedAt = time.Now()
				updated = d.Connections[i]
				return nil
			}
		}
		return errors.New("no connection")
	})
	if err != nil {
		writeErr(w, http.StatusNotFound, "no connection")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"connection": updated})
}

func (s *Server) validateConnection(ctx context.Context, conn Connection) (string, error) {
	if s.cfg.ValidateConnection != nil {
		return s.cfg.ValidateConnection(ctx, conn)
	}
	cfg, err := config.LoadAWSConfigExternal(ctx, "", conn.Region, conn.RoleARN, conn.ExternalID)
	if err != nil {
		return "", err
	}
	return config.GetAccountID(ctx, cfg)
}

func (s *Server) handleValidateConnection(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	conn, ok := s.cfg.Store.connectionForUser(user.ID)
	if !ok || conn.RoleARN == "" {
		writeErr(w, http.StatusBadRequest, "save a role ARN first")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	accountID, err := s.validateConnection(ctx, conn)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "could not assume role — check the trust policy ExternalId and principal. AWS said: "+err.Error())
		return
	}
	_ = s.cfg.Store.mutate(func(d *dbData) error {
		for i := range d.Connections {
			if d.Connections[i].UserID == user.ID {
				d.Connections[i].Verified = true
				d.Connections[i].AccountID = accountID
				d.Connections[i].UpdatedAt = time.Now()
			}
		}
		return nil
	})
	conn.Verified, conn.AccountID = true, accountID
	writeJSON(w, http.StatusOK, map[string]any{"connection": conn})
}

func (s *Server) handlePolicyDownload(w http.ResponseWriter, r *http.Request) {
	raw, err := combinedPolicyJSON()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "policy generation failed")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="cloudcost-readonly-policy.json"`)
	_, _ = w.Write(raw)
}

func (s *Server) handleCFNDownload(w http.ResponseWriter, r *http.Request) {
	conn, ok := s.cfg.Store.connectionForUser(currentUser(r).ID)
	if !ok {
		writeErr(w, http.StatusNotFound, "no connection")
		return
	}
	w.Header().Set("Content-Type", "text/yaml")
	w.Header().Set("Content-Disposition", `attachment; filename="cloudcost-role.yaml"`)
	_, _ = w.Write([]byte(cloudFormationTemplate(s.cfg.PrincipalARN, conn.ExternalID)))
}

// ---- scan handlers ----

func (s *Server) runScan(ctx context.Context, conn Connection) (*models.ScanReport, error) {
	if s.cfg.RunScan != nil {
		return s.cfg.RunScan(ctx, conn)
	}
	cfg, err := config.LoadAWSConfigExternal(ctx, "", conn.Region, conn.RoleARN, conn.ExternalID)
	if err != nil {
		return nil, err
	}
	accountID, err := config.GetAccountID(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("assume role / get account: %w", err)
	}
	regions := []string{conn.Region}
	if conn.AllRegions {
		regions = config.GetAllRegions()
	}
	findings, coverage := engine.Run(ctx, cfg, engine.Options{
		Regions: regions, Cost: true, Security: true,
	})
	report := models.BuildReport(accountID, findings, coverage, 0)
	return &report, nil
}

func (s *Server) handleCreateScan(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	conn, ok := s.cfg.Store.connectionForUser(user.ID)
	if !ok || !conn.Verified {
		writeErr(w, http.StatusBadRequest, "connect and validate your AWS role first")
		return
	}
	// One active scan per user keeps the MVP honest about capacity.
	for _, sc := range s.cfg.Store.scansForUser(user.ID) {
		if sc.Status == ScanQueued || sc.Status == ScanRunning {
			writeErr(w, http.StatusConflict, "a scan is already running")
			return
		}
	}
	id, _ := randomToken(16)
	scan := Scan{ID: id, UserID: user.ID, ConnectionID: conn.ID, Status: ScanQueued, CreatedAt: time.Now()}
	if err := s.cfg.Store.mutate(func(d *dbData) error {
		d.Scans = append(d.Scans, scan)
		return nil
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, "could not queue scan")
		return
	}
	go s.executeScan(scan.ID, conn)
	writeJSON(w, http.StatusAccepted, map[string]any{"scan": scanSummary(scan)})
}

func (s *Server) executeScan(scanID string, conn Connection) {
	now := time.Now()
	_ = s.cfg.Store.mutate(func(d *dbData) error {
		for i := range d.Scans {
			if d.Scans[i].ID == scanID {
				d.Scans[i].Status = ScanRunning
				d.Scans[i].StartedAt = &now
			}
		}
		return nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	report, err := s.runScan(ctx, conn)
	finished := time.Now()
	_ = s.cfg.Store.mutate(func(d *dbData) error {
		for i := range d.Scans {
			if d.Scans[i].ID == scanID {
				d.Scans[i].FinishedAt = &finished
				if err != nil {
					d.Scans[i].Status = ScanFailed
					d.Scans[i].Error = err.Error()
				} else {
					d.Scans[i].Status = ScanDone
					d.Scans[i].Report = report
				}
			}
		}
		return nil
	})
}

type scanSummaryT struct {
	ID            string     `json:"id"`
	Status        ScanStatus `json:"status"`
	Error         string     `json:"error,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	FinishedAt    *time.Time `json:"finished_at,omitempty"`
	TotalSavings  *float64   `json:"total_savings,omitempty"`
	CostCount     *int       `json:"cost_count,omitempty"`
	SecurityCount *int       `json:"security_count,omitempty"`
	SecurityScore *int       `json:"security_score,omitempty"`
	CoverageGaps  *int       `json:"coverage_gaps,omitempty"`
}

func scanSummary(sc Scan) scanSummaryT {
	out := scanSummaryT{ID: sc.ID, Status: sc.Status, Error: sc.Error, CreatedAt: sc.CreatedAt, FinishedAt: sc.FinishedAt}
	if sc.Report != nil {
		gaps := len(sc.Report.FailedCoverage())
		score := SecurityScore(sc.Report)
		out.TotalSavings = &sc.Report.TotalSavings
		out.CostCount = &sc.Report.CostCount
		out.SecurityCount = &sc.Report.SecurityCount
		out.SecurityScore = &score
		out.CoverageGaps = &gaps
	}
	return out
}

func (s *Server) handleListScans(w http.ResponseWriter, r *http.Request) {
	scans := s.cfg.Store.scansForUser(currentUser(r).ID)
	out := make([]scanSummaryT, 0, len(scans))
	for _, sc := range scans {
		out = append(out, scanSummary(sc))
	}
	writeJSON(w, http.StatusOK, map[string]any{"scans": out})
}

func (s *Server) handleGetScan(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	scan, ok := s.cfg.Store.scanForUser(user.ID, r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "scan not found")
		return
	}
	resp := map[string]any{"scan": scan}
	if scan.Report != nil {
		resp["security_score"] = SecurityScore(scan.Report)
		// Trend vs previous completed scan.
		for _, prev := range s.cfg.Store.scansForUser(user.ID) {
			if prev.ID != scan.ID && prev.Status == ScanDone && prev.CreatedAt.Before(scan.CreatedAt) {
				resp["trend"] = DiffReports(scan.Report, prev.Report)
				break
			}
		}
		if _, has := resp["trend"]; !has {
			resp["trend"] = Trend{HasPrevious: false}
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	conn, _ := s.cfg.Store.connectionForUser(user.ID)
	scans := s.cfg.Store.scansForUser(user.ID)
	resp := map[string]any{"connection": conn, "principal_arn": s.cfg.PrincipalARN}
	var done []Scan
	for _, sc := range scans {
		if sc.Status == ScanDone {
			done = append(done, sc)
		}
	}
	if len(scans) > 0 {
		resp["latest_scan"] = scanSummary(scans[0])
	}
	if len(done) > 0 {
		latest := done[0]
		resp["report"] = latest.Report
		resp["security_score"] = SecurityScore(latest.Report)
		if len(done) > 1 {
			resp["trend"] = DiffReports(latest.Report, done[1].Report)
		} else {
			resp["trend"] = Trend{HasPrevious: false}
		}
	}
	writeJSON(w, http.StatusOK, resp)
}
