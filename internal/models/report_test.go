package models

import "testing"

func cost(id, resource string, monthly float64) Finding {
	return Finding{ID: id, Category: FindingCost, ResourceType: ResourceEC2Instance,
		ResourceID: resource, Region: "ap-south-1", Severity: SeverityHigh, MonthlyCost: monthly}
}

func TestDedupeCostByResourceKeepsHighestSaving(t *testing.T) {
	findings := []Finding{
		cost("ec2-underutilized-i-1", "i-1", 40),
		cost("rightsize-i-1", "i-1", 65),
		cost("schedule-i-1", "i-1", 30),
		cost("ec2-underutilized-i-2", "i-2", 20),
	}
	got := DedupeFindings(findings)
	if len(got) != 2 {
		t.Fatalf("expected 2 findings after dedupe, got %d", len(got))
	}
	report := BuildReport("123456789012", findings, nil, 0)
	if report.TotalSavings != 85 {
		t.Fatalf("expected deduped savings 85, got %.2f", report.TotalSavings)
	}
}

func TestSecurityFindingsOnSameResourceAreNotDeduped(t *testing.T) {
	findings := []Finding{
		{ID: "rds-public-db1", Category: FindingSecurity, ResourceID: "db1", Severity: SeverityCritical},
		{ID: "rds-unencrypted-db1", Category: FindingSecurity, ResourceID: "db1", Severity: SeverityHigh},
		{ID: "rds-public-db1", Category: FindingSecurity, ResourceID: "db1", Severity: SeverityCritical},
	}
	report := BuildReport("123456789012", findings, nil, 0)
	if report.SecurityCount != 2 || report.CriticalCount != 1 || report.HighCount != 1 {
		t.Fatalf("unexpected counts: %+v", report)
	}
	if report.TotalSavings != 0 {
		t.Fatalf("security findings must not add savings, got %.2f", report.TotalSavings)
	}
}

func TestLegacyFindingWithoutCategoryCountsAsCost(t *testing.T) {
	report := BuildReport("1", []Finding{{ID: "x", ResourceID: "r", MonthlyCost: 10, Severity: SeverityLow}}, nil, 0)
	if report.CostCount != 1 || report.TotalSavings != 10 {
		t.Fatalf("unexpected report: %+v", report)
	}
}

func TestFailedCoverage(t *testing.T) {
	report := BuildReport("1", nil, []CoverageEntry{
		{Scanner: "ebs", Status: "scanned"},
		{Scanner: "iam", Status: "failed", Error: "AccessDenied"},
	}, 0)
	if len(report.FailedCoverage()) != 1 {
		t.Fatalf("expected 1 failed coverage entry, got %+v", report.Coverage)
	}
	if report.Findings == nil {
		t.Fatal("findings must serialize as [] not null")
	}
}
