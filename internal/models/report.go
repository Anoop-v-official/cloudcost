package models

import "time"

// DedupeFindings prevents double-counted savings.
//
// Cost scanners overlap by design (an instance can be underutilized,
// right-sizeable and schedule-able at once), so cost findings are deduped
// per resource, keeping the highest-saving one. Security findings are
// distinct misconfigurations even on the same resource (a public AND
// unencrypted database is two problems), so they are deduped only by ID.
func DedupeFindings(findings []Finding) []Finding {
	var out []Finding
	index := make(map[string]int)
	for _, f := range findings {
		var key string
		if f.EffectiveCategory() == FindingSecurity {
			key = "security|" + f.ID
		} else {
			key = "cost|" + f.Region + "|" + string(f.ResourceType) + "|" + f.ResourceID
		}
		if i, ok := index[key]; ok {
			if f.MonthlyCost > out[i].MonthlyCost {
				out[i] = f
			}
			continue
		}
		index[key] = len(out)
		out = append(out, f)
	}
	return out
}

// BuildReport dedupes findings and computes totals. TotalSavings sums only
// cost findings, after dedupe, so overlapping scanners cannot inflate it.
func BuildReport(accountID string, findings []Finding, coverage []CoverageEntry, ignored int) ScanReport {
	findings = DedupeFindings(findings)
	if findings == nil {
		findings = []Finding{}
	}
	report := ScanReport{
		AccountID:     accountID,
		ScanDate:      time.Now(),
		TotalFindings: len(findings),
		Findings:      findings,
		IgnoredCount:  ignored,
		Coverage:      coverage,
	}
	for _, f := range findings {
		if f.EffectiveCategory() == FindingSecurity {
			report.SecurityCount++
		} else {
			report.CostCount++
			report.TotalSavings += f.MonthlyCost
		}
		switch f.Severity {
		case SeverityCritical:
			report.CriticalCount++
		case SeverityHigh:
			report.HighCount++
		case SeverityMedium:
			report.MediumCount++
		case SeverityLow:
			report.LowCount++
		}
	}
	return report
}

// FailedCoverage returns only the checks that did not run successfully.
func (r ScanReport) FailedCoverage() []CoverageEntry {
	var failed []CoverageEntry
	for _, c := range r.Coverage {
		if c.Status == "failed" {
			failed = append(failed, c)
		}
	}
	return failed
}
