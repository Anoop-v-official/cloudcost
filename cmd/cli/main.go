package main

import (
	"context"
	"fmt"
	"os"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/fatih/color"
	"github.com/spf13/cobra"

	"github.com/Anoop-v-official/cloudcost/internal/config"
	"github.com/Anoop-v-official/cloudcost/internal/ignore"
	"github.com/Anoop-v-official/cloudcost/internal/interactive"
	"github.com/Anoop-v-official/cloudcost/internal/models"
	"github.com/Anoop-v-official/cloudcost/internal/reporter"
	"github.com/Anoop-v-official/cloudcost/internal/scanner"
)

var (
	profile         string
	region          string
	roleARN         string
	output          string
	verbose         bool
	snapshotAge     int
	amiAge          int
	allRegions      bool
	outputFile      string
	interactiveMode bool
	costOnly        bool
	securityOnly    bool
	noIgnore        bool
)

func main() {
	rootCmd := &cobra.Command{
		Use:   "cloudcost",
		Short: "☁️  CloudCost — AWS cost optimizer and security auditor",
		Long: `CloudCost scans your AWS account for cost waste and security
misconfigurations. Scanning is read-only; the separate fix command can
apply fixes interactively, one confirmed finding at a time.`,
	}

	scanCmd := &cobra.Command{
		Use:   "scan",
		Short: "Scan AWS account for cost waste and security issues (read-only)",
		Long: `Read-only scan. By default both cost and security checks run;
use --cost or --security to run only one category. Checks that fail
(e.g. missing IAM permissions) are reported as coverage gaps, never
silently treated as clean.`,
		RunE: runScan,
	}
	scanCmd.Flags().StringVarP(&profile, "profile", "p", "", "AWS CLI profile name")
	scanCmd.Flags().StringVarP(&region, "region", "r", "", "AWS region to scan (default: profile's region)")
	scanCmd.Flags().StringVar(&roleARN, "role-arn", "", "IAM Role ARN for cross-account access")
	scanCmd.Flags().StringVarP(&output, "output", "o", "text", "Output format: text, json")
	scanCmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "Show detailed information")
	scanCmd.Flags().IntVar(&snapshotAge, "snapshot-age", 30, "Flag snapshots older than N days")
	scanCmd.Flags().IntVar(&amiAge, "ami-age", 90, "Flag AMIs older than N days")
	scanCmd.Flags().BoolVar(&allRegions, "all-regions", false, "Scan all major AWS regions")
	scanCmd.Flags().StringVar(&outputFile, "save", "", "Save report to file (JSON)")
	scanCmd.Flags().BoolVar(&costOnly, "cost", false, "Run cost checks only")
	scanCmd.Flags().BoolVar(&securityOnly, "security", false, "Run security checks only")
	scanCmd.Flags().BoolVar(&noIgnore, "no-ignore", false, "Show findings previously ignored")
	scanCmd.Flags().BoolVar(&interactiveMode, "fix", false, "Interactive fix mode — walk through cost findings and fix them")

	fixCmd := &cobra.Command{
		Use:   "fix",
		Short: "Interactive fix mode — scan cost findings and fix them one by one",
		Long: `Scans for cost findings, then walks you through each one.
Nothing runs without you typing 'yes' for that finding. Security
findings are report-only in this release; fix them using the
remediation shown by 'cloudcost scan --security'.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			interactiveMode = true
			costOnly = true
			securityOnly = false
			return runScan(cmd, args)
		},
	}
	fixCmd.Flags().StringVarP(&profile, "profile", "p", "", "AWS CLI profile name")
	fixCmd.Flags().StringVarP(&region, "region", "r", "", "AWS region to scan")
	fixCmd.Flags().StringVar(&roleARN, "role-arn", "", "IAM Role ARN for cross-account access")
	fixCmd.Flags().IntVar(&snapshotAge, "snapshot-age", 30, "Flag snapshots older than N days")
	fixCmd.Flags().IntVar(&amiAge, "ami-age", 90, "Flag AMIs older than N days")
	fixCmd.Flags().BoolVar(&allRegions, "all-regions", false, "Scan all major AWS regions")

	rootCmd.AddCommand(scanCmd)
	rootCmd.AddCommand(fixCmd)

	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

// collector accumulates findings and per-check coverage.
type collector struct {
	findings []models.Finding
	coverage []models.CoverageEntry
}

func (c *collector) run(ctx context.Context, name, region string,
	fn func(context.Context) ([]models.Finding, error)) {
	found, err := fn(ctx)
	entry := models.CoverageEntry{Scanner: name, Region: region, Status: "scanned", Findings: len(found)}
	if err != nil {
		entry.Status = "failed"
		entry.Error = err.Error()
		entry.Findings = 0
	} else {
		c.findings = append(c.findings, found...)
	}
	c.coverage = append(c.coverage, entry)
}

func (c *collector) add(found []models.Finding, coverage []models.CoverageEntry) {
	c.findings = append(c.findings, found...)
	c.coverage = append(c.coverage, coverage...)
}

func runScan(cmd *cobra.Command, args []string) error {
	ctx := context.Background()
	runCost := !securityOnly || costOnly
	runSecurity := !costOnly || securityOnly

	cyan := color.New(color.FgCyan, color.Bold)
	cyan.Println()
	cyan.Println("  ☁️  CloudCost Scanner")
	cyan.Println("  Finding wasted money and security gaps in your AWS account...")
	fmt.Println()

	cfg, err := config.LoadAWSConfig(ctx, profile, region, roleARN)
	if err != nil {
		return fmt.Errorf("❌ Failed to load AWS config: %w\n  Make sure your profile/credentials are configured correctly", err)
	}
	accountID, err := config.GetAccountID(ctx, cfg)
	if err != nil {
		return fmt.Errorf("❌ Failed to get account ID: %w", err)
	}

	fmt.Printf("  📋 Account: %s\n", accountID)
	if profile != "" {
		fmt.Printf("  👤 Profile: %s\n", profile)
	}
	regions := []string{cfg.Region}
	if allRegions {
		regions = config.GetAllRegions()
	}
	fmt.Printf("  🌍 Regions: %v\n", regions)
	fmt.Printf("  🔎 Checks: cost=%v security=%v\n\n", runCost, runSecurity)

	c := &collector{}
	for _, r := range regions {
		if len(regions) > 1 {
			fmt.Printf("  🔍 Scanning %s...\n", r)
		}
		if runCost {
			scanCostRegion(ctx, cfg, r, c)
		}
		if runSecurity {
			fmt.Printf("    🛡️  Running security checks...")
			found, coverage := scanner.NewSecurityScanner(cfg, r).ScanRegion(ctx)
			c.add(found, coverage)
			color.New(color.FgGreen).Println(" ✓")
		}
	}
	if runSecurity {
		// IAM, S3 and CloudTrail are account-global: run once, not per region.
		fmt.Printf("    🛡️  Running global security checks (IAM, S3, CloudTrail)...")
		found, coverage := scanner.NewSecurityScanner(cfg, regions[0]).ScanGlobal(ctx)
		c.add(found, coverage)
		color.New(color.FgGreen).Println(" ✓")
	}

	findings := c.findings
	ignored := 0
	if !noIgnore {
		if store, err := loadIgnoreStore(); err == nil {
			findings, ignored = store.Filter(findings)
		} else {
			fmt.Fprintf(os.Stderr, "  ⚠️  Could not load ignore list: %v\n", err)
		}
	}

	report := models.BuildReport(accountID, findings, c.coverage, ignored)

	if interactiveMode {
		interactive.RunInteractive(report, profile, region)
		return nil
	}

	fmt.Println()
	switch output {
	case "json":
		if err := reporter.PrintJSON(report); err != nil {
			return fmt.Errorf("failed to output JSON: %w", err)
		}
	default:
		reporter.PrintReport(report)
	}

	if outputFile != "" {
		if err := reporter.SaveJSON(report, outputFile); err != nil {
			return fmt.Errorf("failed to save report: %w", err)
		}
		fmt.Printf("  💾 Report saved to %s\n\n", outputFile)
	}
	return nil
}

func loadIgnoreStore() (*ignore.Store, error) {
	path, err := ignore.DefaultPath()
	if err != nil {
		return nil, err
	}
	return ignore.Load(path)
}

func scanCostRegion(ctx context.Context, cfg aws.Config, r string, c *collector) {
	green := color.New(color.FgGreen)

	fmt.Printf("    📦 Scanning EBS volumes & snapshots...")
	ebs := scanner.NewEBSScanner(cfg, r)
	c.run(ctx, "cost:ebs-unattached", r, ebs.ScanUnattachedVolumes)
	c.run(ctx, "cost:ebs-gp2", r, ebs.ScanGP2Volumes)
	c.run(ctx, "cost:ebs-old-snapshots", r, func(ctx context.Context) ([]models.Finding, error) {
		return ebs.ScanOldSnapshots(ctx, snapshotAge)
	})
	c.run(ctx, "cost:ebs-oversized", r, ebs.ScanOversizedVolumes)
	green.Println(" ✓")

	fmt.Printf("    🖥️  Scanning EC2 instances & IPs...")
	ec2s := scanner.NewEC2Scanner(cfg, r)
	c.run(ctx, "cost:elastic-ips", r, ec2s.ScanUnusedElasticIPs)
	c.run(ctx, "cost:ec2-underutilized", r, ec2s.ScanUnderutilizedInstances)
	c.run(ctx, "cost:ec2-stopped", r, ec2s.ScanStoppedInstancesWithVolumes)
	c.run(ctx, "cost:old-amis", r, func(ctx context.Context) ([]models.Finding, error) {
		return ec2s.ScanOldAMIs(ctx, amiAge)
	})
	green.Println(" ✓")

	fmt.Printf("    🌐 Scanning Load Balancers & NAT Gateways...")
	net := scanner.NewNetworkScanner(cfg, r)
	c.run(ctx, "cost:nat-gateways", r, net.ScanNATGateways)
	c.run(ctx, "cost:idle-load-balancers", r, net.ScanIdleLoadBalancers)
	c.run(ctx, "cost:orphaned-target-groups", r, net.ScanOrphanedTargetGroups)
	green.Println(" ✓")

	fmt.Printf("    ⚡ Analyzing instance right-sizing...")
	c.run(ctx, "cost:right-sizing", r, scanner.NewRightSizeScanner(cfg, r).ScanOverProvisioned)
	green.Println(" ✓")

	fmt.Printf("    🕐 Detecting auto-stop/start candidates...")
	c.run(ctx, "cost:scheduling", r, scanner.NewScheduleScanner(cfg, r).ScanScheduleCandidates)
	green.Println(" ✓")

	fmt.Printf("    🗄️  Scanning RDS & DocumentDB...")
	rds := scanner.NewRDSScanner(cfg, r)
	c.run(ctx, "cost:rds-idle", r, rds.ScanIdleRDSInstances)
	c.run(ctx, "cost:documentdb", r, rds.ScanDocumentDBClusters)
	green.Println(" ✓")

	fmt.Printf("    ☸️  Scanning EKS clusters...")
	c.run(ctx, "cost:eks", r, scanner.NewEKSScanner(cfg, r).ScanEKSClusters)
	green.Println(" ✓")

	fmt.Printf("    🪣 Scanning S3 buckets...")
	c.run(ctx, "cost:s3", r, scanner.NewS3Scanner(cfg, r).ScanS3Buckets)
	green.Println(" ✓")

	fmt.Printf("    ⚡ Scanning Lambda functions...")
	c.run(ctx, "cost:lambda", r, scanner.NewLambdaScanner(cfg, r).ScanLambdaFunctions)
	green.Println(" ✓")

	fmt.Printf("    📝 Scanning CloudWatch Log groups...")
	c.run(ctx, "cost:cloudwatch-logs", r, scanner.NewCloudWatchLogsScanner(cfg, r).ScanLogGroups)
	green.Println(" ✓")

	fmt.Printf("    🔴 Scanning ElastiCache clusters...")
	c.run(ctx, "cost:elasticache", r, scanner.NewElastiCacheScanner(cfg, r).ScanElastiCacheClusters)
	green.Println(" ✓")
}
