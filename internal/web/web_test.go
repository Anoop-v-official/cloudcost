package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Anoop-v-official/cloudcost/internal/models"
)

func TestPasswordHashing(t *testing.T) {
	hash, err := hashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !verifyPassword("correct horse battery", hash) {
		t.Fatal("correct password rejected")
	}
	if verifyPassword("wrong password", hash) {
		t.Fatal("wrong password accepted")
	}
	if verifyPassword("correct horse battery", "garbage") {
		t.Fatal("garbage hash accepted")
	}
}

func TestExternalIDUnique(t *testing.T) {
	a, _ := newExternalID()
	b, _ := newExternalID()
	if a == b || !strings.HasPrefix(a, "cloudcost-") || len(a) < 30 {
		t.Fatalf("bad external IDs: %q %q", a, b)
	}
}

func TestTrendDiff(t *testing.T) {
	mk := func(ids ...string) *models.ScanReport {
		r := &models.ScanReport{}
		for _, id := range ids {
			r.Findings = append(r.Findings, models.Finding{ID: id, Category: models.FindingSecurity})
		}
		r.SecurityCount = len(ids)
		return r
	}
	prev := mk("a", "b", "c")
	prev.TotalSavings = 100
	cur := mk("b", "c", "d")
	cur.TotalSavings = 60
	trend := DiffReports(cur, prev)
	if !trend.HasPrevious || trend.NewFindings != 1 || trend.FixedFindings != 1 {
		t.Fatalf("bad trend: %+v", trend)
	}
	if trend.SavingsDelta != -40 || trend.SecurityDelta != 0 {
		t.Fatalf("bad deltas: %+v", trend)
	}
	if DiffReports(cur, nil).HasPrevious {
		t.Fatal("nil previous must report no trend")
	}
}

func TestSecurityScore(t *testing.T) {
	r := &models.ScanReport{Findings: []models.Finding{
		{Category: models.FindingSecurity, Severity: models.SeverityCritical},
		{Category: models.FindingSecurity, Severity: models.SeverityHigh},
		{Category: models.FindingCost, Severity: models.SeverityCritical},
	}}
	if got := SecurityScore(r); got != 77 {
		t.Fatalf("score = %d, want 77", got)
	}
}

// The downloadable policy must cover every action in the CLI policy files.
func TestPolicySupersetOfFiles(t *testing.T) {
	have := map[string]bool{}
	for _, a := range readOnlyActions {
		have[a] = true
	}
	for _, file := range []string{"../../iam-policy.json", "../../iam-policy-security.json"} {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Statement []struct{ Action []string }
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		for _, st := range doc.Statement {
			for _, action := range st.Action {
				if !have[action] {
					t.Errorf("%s action %s missing from web policy", file, action)
				}
			}
		}
	}
}

func testServer(t *testing.T) (*Server, *httptest.Server) {
	t.Helper()
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(ServerConfig{
		Store:        store,
		PrincipalARN: "arn:aws:iam::111122223333:role/CloudCostServer",
		ValidateConnection: func(ctx context.Context, conn Connection) (string, error) {
			if conn.ExternalID == "" {
				t.Error("external ID missing in validation")
			}
			return "123456789012", nil
		},
		RunScan: func(ctx context.Context, conn Connection) (*models.ScanReport, error) {
			report := models.BuildReport("123456789012", []models.Finding{
				{ID: "cost-1", Category: models.FindingCost, ResourceType: models.ResourceEBSVolume,
					ResourceID: "vol-1", Region: "ap-south-1", Severity: models.SeverityHigh,
					Title: "Unattached volume", MonthlyCost: 42},
				{ID: "sec-1", Category: models.FindingSecurity, ResourceType: models.ResourceSecurityGroup,
					ResourceID: "sg-1", Region: "ap-south-1", Severity: models.SeverityCritical,
					Title: "SSH open to world", Evidence: "0.0.0.0/0:22", Remediation: "Restrict source"},
			}, []models.CoverageEntry{{Scanner: "cost:ebs", Status: "scanned", Findings: 1},
				{Scanner: "security:iam", Status: "failed", Error: "AccessDenied"}}, 0)
			return &report, nil
		},
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, ts
}

type client struct {
	t      *testing.T
	base   string
	cookie string
	csrf   string
}

func (c *client) do(method, path, body string, csrf bool) (int, map[string]any) {
	c.t.Helper()
	req, _ := http.NewRequest(method, c.base+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if c.cookie != "" {
		req.Header.Set("Cookie", c.cookie)
	}
	if csrf {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	if sc := resp.Header.Get("Set-Cookie"); sc != "" {
		c.cookie = strings.Split(sc, ";")[0]
		if !strings.Contains(sc, "HttpOnly") {
			c.t.Fatal("session cookie must be HttpOnly")
		}
	}
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestAuthAndScanFlow(t *testing.T) {
	_, ts := testServer(t)
	c := &client{t: t, base: ts.URL}

	if code, _ := c.do("GET", "/api/me", "", false); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /api/me = %d, want 401", code)
	}
	if code, _ := c.do("POST", "/api/signup", `{"email":"a@b.co","password":"short"}`, false); code != http.StatusBadRequest {
		t.Fatalf("short password = %d, want 400", code)
	}
	code, out := c.do("POST", "/api/signup", `{"email":"a@b.co","password":"long-enough-password"}`, false)
	if code != http.StatusCreated {
		t.Fatalf("signup = %d (%v)", code, out)
	}
	c.csrf, _ = out["csrf_token"].(string)
	if c.csrf == "" || c.cookie == "" {
		t.Fatal("signup must set session cookie + CSRF token")
	}
	if code, _ := c.do("POST", "/api/signup", `{"email":"a@b.co","password":"long-enough-password"}`, false); code != http.StatusConflict {
		t.Fatalf("duplicate signup = %d, want 409", code)
	}
	// CSRF: state change without token is rejected.
	if code, _ := c.do("POST", "/api/connection", `{"role_arn":"arn:aws:iam::123456789012:role/CloudCostReadOnly"}`, false); code != http.StatusForbidden {
		t.Fatalf("missing CSRF = %d, want 403", code)
	}
	// Scan before validation is rejected.
	if code, _ := c.do("POST", "/api/scans", `{}`, true); code != http.StatusBadRequest {
		t.Fatalf("scan before validate = %d, want 400", code)
	}
	if code, out := c.do("POST", "/api/connection", `{"role_arn":"not-an-arn"}`, true); code != http.StatusBadRequest {
		t.Fatalf("bad ARN = %d (%v), want 400", code, out)
	}
	if code, _ := c.do("POST", "/api/connection", `{"role_arn":"arn:aws:iam::123456789012:role/CloudCostReadOnly","region":"ap-south-1"}`, true); code != http.StatusOK {
		t.Fatalf("save connection = %d", code)
	}
	code, out = c.do("POST", "/api/connection/validate", `{}`, true)
	if code != http.StatusOK {
		t.Fatalf("validate = %d (%v)", code, out)
	}
	conn := out["connection"].(map[string]any)
	if conn["account_id"] != "123456789012" || conn["verified"] != true {
		t.Fatalf("connection not verified: %v", conn)
	}
	code, out = c.do("POST", "/api/scans", `{}`, true)
	if code != http.StatusAccepted {
		t.Fatalf("create scan = %d (%v)", code, out)
	}
	scanID := out["scan"].(map[string]any)["id"].(string)
	deadline := time.Now().Add(5 * time.Second)
	for {
		code, out = c.do("GET", "/api/scans/"+scanID, "", false)
		if code != http.StatusOK {
			t.Fatalf("get scan = %d", code)
		}
		status := out["scan"].(map[string]any)["status"]
		if status == "done" {
			break
		}
		if status == "failed" || time.Now().After(deadline) {
			t.Fatalf("scan status = %v", status)
		}
		time.Sleep(20 * time.Millisecond)
	}
	report := out["scan"].(map[string]any)["report"].(map[string]any)
	if report["total_savings"].(float64) != 42 || report["security_count"].(float64) != 1 {
		t.Fatalf("bad report: %v", report)
	}
	if out["security_score"].(float64) != 85 {
		t.Fatalf("security score = %v, want 85", out["security_score"])
	}
	// Wrong password login rejected; correct login works.
	c2 := &client{t: t, base: ts.URL}
	if code, _ := c2.do("POST", "/api/login", `{"email":"a@b.co","password":"wrong-password"}`, false); code != http.StatusUnauthorized {
		t.Fatalf("wrong login = %d, want 401", code)
	}
	if code, _ := c2.do("POST", "/api/login", `{"email":"a@b.co","password":"long-enough-password"}`, false); code != http.StatusOK {
		t.Fatalf("login = %d", code)
	}
}
