package web

import "github.com/Anoop-v-official/cloudcost/internal/models"

// Trend compares a scan report with the previous completed scan.
type Trend struct {
	HasPrevious   bool     `json:"has_previous"`
	NewFindings   int      `json:"new_findings"`
	FixedFindings int      `json:"fixed_findings"`
	SavingsDelta  float64  `json:"savings_delta"`  // current - previous, $/mo
	SecurityDelta int      `json:"security_delta"` // current - previous count
	CostDelta     int      `json:"cost_delta"`     // current - previous count
	NewIDs        []string `json:"new_ids,omitempty"`
	FixedIDs      []string `json:"fixed_ids,omitempty"`
}

func findingKey(f models.Finding) string {
	return string(f.EffectiveCategory()) + "|" + f.ID
}

// DiffReports computes new/fixed findings by stable finding ID.
func DiffReports(current, previous *models.ScanReport) Trend {
	if current == nil || previous == nil {
		return Trend{HasPrevious: false}
	}
	cur := map[string]bool{}
	for _, f := range current.Findings {
		cur[findingKey(f)] = true
	}
	prev := map[string]bool{}
	for _, f := range previous.Findings {
		prev[findingKey(f)] = true
	}
	t := Trend{
		HasPrevious:   true,
		SavingsDelta:  current.TotalSavings - previous.TotalSavings,
		SecurityDelta: current.SecurityCount - previous.SecurityCount,
		CostDelta:     current.CostCount - previous.CostCount,
	}
	for id := range cur {
		if !prev[id] {
			t.NewFindings++
			t.NewIDs = append(t.NewIDs, id)
		}
	}
	for id := range prev {
		if !cur[id] {
			t.FixedFindings++
			t.FixedIDs = append(t.FixedIDs, id)
		}
	}
	return t
}

// SecurityScore is a simple 0-100 posture score: 100 minus weighted
// security findings, floored at 0. It is a trend indicator, not a
// compliance grade.
func SecurityScore(r *models.ScanReport) int {
	if r == nil {
		return 100
	}
	score := 100
	for _, f := range r.Findings {
		if f.EffectiveCategory() != models.FindingSecurity {
			continue
		}
		switch f.Severity {
		case models.SeverityCritical:
			score -= 15
		case models.SeverityHigh:
			score -= 8
		case models.SeverityMedium:
			score -= 3
		case models.SeverityLow:
			score -= 1
		}
	}
	if score < 0 {
		score = 0
	}
	return score
}
