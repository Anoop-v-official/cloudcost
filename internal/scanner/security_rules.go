package scanner

import (
	"sort"
	"time"

	"github.com/Anoop-v-official/cloudcost/internal/models"
)

// SensitivePorts are ports that should never be reachable from 0.0.0.0/0.
var SensitivePorts = map[int32]string{
	22:    "SSH",
	23:    "Telnet",
	3389:  "RDP",
	3306:  "MySQL",
	5432:  "PostgreSQL",
	1433:  "MSSQL",
	27017: "MongoDB",
	6379:  "Redis",
	9200:  "Elasticsearch",
	11211: "Memcached",
	2375:  "Docker API",
	5900:  "VNC",
}

// OpenSensitivePorts returns sensitive ports covered by a port range.
// A nil range (all protocols / all ports) covers every sensitive port.
func OpenSensitivePorts(from, to *int32) []int32 {
	var ports []int32
	for p := range SensitivePorts {
		if from == nil || to == nil || (p >= *from && p <= *to) {
			ports = append(ports, p)
		}
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
	return ports
}

// SecurityGroupSeverity rates an internet-open sensitive port. Remote
// administration and unauthenticated data stores are critical.
func SecurityGroupSeverity(port int32) models.Severity {
	switch port {
	case 22, 23, 3389, 2375, 5900, 6379, 9200, 11211, 27017:
		return models.SeverityCritical
	default:
		return models.SeverityHigh
	}
}

const MaxAccessKeyAgeDays = 90

// AccessKeyTooOld reports whether an active key exceeds the rotation limit.
func AccessKeyTooOld(created, now time.Time) bool {
	return now.Sub(created) > MaxAccessKeyAgeDays*24*time.Hour
}

const CertExpiryWarningDays = 30

// CertExpiringSoon reports whether a certificate expires within the warning
// window (already-expired certificates count too).
func CertExpiringSoon(notAfter, now time.Time) bool {
	return notAfter.Before(now.Add(CertExpiryWarningDays * 24 * time.Hour))
}

func boolVal(b *bool) bool { return b != nil && *b }
func strVal(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
