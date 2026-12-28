// Command server runs the CloudCost web application.
//
// Environment:
//
//	PORT                     listen port (default 8080)
//	DATA_DIR                 data directory (default ./data)
//	SESSION_SECRET           required when ENV=production (fail closed)
//	ENV                      "production" enables production gates
//	BASE_URL                 public URL; https:// enables Secure cookies
//	CLOUDCOST_PRINCIPAL_ARN  IAM principal customers trust in their role;
//	                         the server's own AWS credentials (env vars,
//	                         instance role, etc.) assume customer roles.
package main

import (
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Anoop-v-official/cloudcost/internal/web"
)

func main() {
	port := envOr("PORT", "8080")
	dataDir := envOr("DATA_DIR", "./data")
	secret := os.Getenv("SESSION_SECRET")
	if os.Getenv("ENV") == "production" && len(secret) < 32 {
		log.Fatal("SESSION_SECRET must be set (32+ chars) when ENV=production")
	}
	if secret == "" {
		log.Print("WARNING: SESSION_SECRET unset — dev mode only")
	}
	store, err := web.OpenStore(dataDir)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	srv := web.NewServer(web.ServerConfig{
		Store:         store,
		SessionSecret: secret,
		SecureCookies: strings.HasPrefix(os.Getenv("BASE_URL"), "https://"),
		PrincipalARN:  os.Getenv("CLOUDCOST_PRINCIPAL_ARN"),
	})
	httpServer := &http.Server{
		Addr:              ":" + port,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("CloudCost web listening on :%s (data: %s)", port, dataDir)
	log.Fatal(httpServer.ListenAndServe())
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
