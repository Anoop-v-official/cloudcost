// Package engine orchestrates cost and security scanners. Both the CLI and
// the web server call Run, so check logic exists exactly once.
package engine

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"

	"github.com/Anoop-v-official/cloudcost/internal/models"
	"github.com/Anoop-v-official/cloudcost/internal/scanner"
)

type Options struct {
	Regions     []string
	Cost        bool
	Security    bool
	SnapshotAge int // days; 0 = 30
	AMIAge      int // days; 0 = 90
	// Progress, if set, receives human-readable stage labels.
	Progress func(string)
}

type collector struct {
	findings []models.Finding
	coverage []models.CoverageEntry
}

func (c *collector) run(ctx context.Context, name, region string, fn func(context.Context) ([]models.Finding, error)) {
	found, err := fn(ctx)
	entry := models.CoverageEntry{Scanner: name, Region: region, Status: "scanned", Findings: len(found)}
	if err != nil {
		entry.Status, entry.Error, entry.Findings = "failed", err.Error(), 0
	} else {
		c.findings = append(c.findings, found...)
	}
	c.coverage = append(c.coverage, entry)
}

func (c *collector) add(found []models.Finding, coverage []models.CoverageEntry) {
	c.findings = append(c.findings, found...)
	c.coverage = append(c.coverage, coverage...)
}

// Run executes the selected checks and returns raw findings plus coverage.
// Callers build the report with models.BuildReport (dedupe + totals).
func Run(ctx context.Context, cfg aws.Config, opts Options) ([]models.Finding, []models.CoverageEntry) {
	if opts.SnapshotAge == 0 {
		opts.SnapshotAge = 30
	}
	if opts.AMIAge == 0 {
		opts.AMIAge = 90
	}
	if len(opts.Regions) == 0 {
		opts.Regions = []string{cfg.Region}
	}
	progress := opts.Progress
	if progress == nil {
		progress = func(string) {}
	}
	c := &collector{}
	for _, r := range opts.Regions {
		if opts.Cost {
			scanCostRegion(ctx, cfg, r, opts, c, progress)
		}
		if opts.Security {
			progress("security:" + r)
			found, coverage := scanner.NewSecurityScanner(cfg, r).ScanRegion(ctx)
			c.add(found, coverage)
		}
	}
	if opts.Security {
		// IAM, S3 and CloudTrail are account-global: run once.
		progress("security:global")
		found, coverage := scanner.NewSecurityScanner(cfg, opts.Regions[0]).ScanGlobal(ctx)
		c.add(found, coverage)
	}
	return c.findings, c.coverage
}

func scanCostRegion(ctx context.Context, cfg aws.Config, r string, opts Options, c *collector, progress func(string)) {
	progress("cost:ebs:" + r)
	ebs := scanner.NewEBSScanner(cfg, r)
	c.run(ctx, "cost:ebs-unattached", r, ebs.ScanUnattachedVolumes)
	c.run(ctx, "cost:ebs-gp2", r, ebs.ScanGP2Volumes)
	c.run(ctx, "cost:ebs-old-snapshots", r, func(ctx context.Context) ([]models.Finding, error) {
		return ebs.ScanOldSnapshots(ctx, opts.SnapshotAge)
	})
	c.run(ctx, "cost:ebs-oversized", r, ebs.ScanOversizedVolumes)

	progress("cost:ec2:" + r)
	ec2s := scanner.NewEC2Scanner(cfg, r)
	c.run(ctx, "cost:elastic-ips", r, ec2s.ScanUnusedElasticIPs)
	c.run(ctx, "cost:ec2-underutilized", r, ec2s.ScanUnderutilizedInstances)
	c.run(ctx, "cost:ec2-stopped", r, ec2s.ScanStoppedInstancesWithVolumes)
	c.run(ctx, "cost:old-amis", r, func(ctx context.Context) ([]models.Finding, error) {
		return ec2s.ScanOldAMIs(ctx, opts.AMIAge)
	})

	progress("cost:network:" + r)
	net := scanner.NewNetworkScanner(cfg, r)
	c.run(ctx, "cost:nat-gateways", r, net.ScanNATGateways)
	c.run(ctx, "cost:idle-load-balancers", r, net.ScanIdleLoadBalancers)
	c.run(ctx, "cost:orphaned-target-groups", r, net.ScanOrphanedTargetGroups)

	progress("cost:right-sizing:" + r)
	c.run(ctx, "cost:right-sizing", r, scanner.NewRightSizeScanner(cfg, r).ScanOverProvisioned)
	c.run(ctx, "cost:scheduling", r, scanner.NewScheduleScanner(cfg, r).ScanScheduleCandidates)

	progress("cost:databases:" + r)
	rds := scanner.NewRDSScanner(cfg, r)
	c.run(ctx, "cost:rds-idle", r, rds.ScanIdleRDSInstances)
	c.run(ctx, "cost:documentdb", r, rds.ScanDocumentDBClusters)
	c.run(ctx, "cost:eks", r, scanner.NewEKSScanner(cfg, r).ScanEKSClusters)
	c.run(ctx, "cost:s3", r, scanner.NewS3Scanner(cfg, r).ScanS3Buckets)
	c.run(ctx, "cost:lambda", r, scanner.NewLambdaScanner(cfg, r).ScanLambdaFunctions)
	c.run(ctx, "cost:cloudwatch-logs", r, scanner.NewCloudWatchLogsScanner(cfg, r).ScanLogGroups)
	c.run(ctx, "cost:elasticache", r, scanner.NewElastiCacheScanner(cfg, r).ScanElastiCacheClusters)
}
