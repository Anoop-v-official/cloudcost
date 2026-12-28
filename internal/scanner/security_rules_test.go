package scanner

import (
	"testing"
	"time"

	"github.com/Anoop-v-official/cloudcost/internal/models"
)

func i32(v int32) *int32 { return &v }

func TestOpenSensitivePorts(t *testing.T) {
	if got := OpenSensitivePorts(i32(22), i32(22)); len(got) != 1 || got[0] != 22 {
		t.Fatalf("ssh range: %v", got)
	}
	if got := OpenSensitivePorts(i32(443), i32(443)); len(got) != 0 {
		t.Fatalf("https must not flag: %v", got)
	}
	if got := OpenSensitivePorts(i32(0), i32(65535)); len(got) != len(SensitivePorts) {
		t.Fatalf("all ports: %v", got)
	}
	if got := OpenSensitivePorts(nil, nil); len(got) != len(SensitivePorts) {
		t.Fatalf("all protocols: %v", got)
	}
	if got := OpenSensitivePorts(i32(3300), i32(3350)); len(got) != 1 || got[0] != 3306 {
		t.Fatalf("range covering mysql: %v", got)
	}
}

func TestSecurityGroupSeverity(t *testing.T) {
	if SecurityGroupSeverity(22) != models.SeverityCritical {
		t.Fatal("ssh open to world is critical")
	}
	if SecurityGroupSeverity(3306) != models.SeverityHigh {
		t.Fatal("mysql open to world is high")
	}
}

func TestAccessKeyTooOld(t *testing.T) {
	now := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	if AccessKeyTooOld(now.AddDate(0, 0, -89), now) {
		t.Fatal("89-day key is within limit")
	}
	if !AccessKeyTooOld(now.AddDate(0, 0, -91), now) {
		t.Fatal("91-day key exceeds limit")
	}
}

func TestCertExpiringSoon(t *testing.T) {
	now := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	if CertExpiringSoon(now.AddDate(0, 0, 60), now) {
		t.Fatal("60 days is fine")
	}
	if !CertExpiringSoon(now.AddDate(0, 0, 10), now) {
		t.Fatal("10 days must warn")
	}
	if !CertExpiringSoon(now.AddDate(0, 0, -1), now) {
		t.Fatal("expired must warn")
	}
}
