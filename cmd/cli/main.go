package main

import (
	"context"
	"fmt"
	"os"

	"github.com/fatih/color"
	"github.com/spf13/cobra"

	"github.com/Anoop-v-official/cloudcost/internal/config"
	"github.com/Anoop-v-official/cloudcost/internal/engine"
	"github.com/Anoop-v-official/cloudcost/internal/ignore"
	"github.com/Anoop-v-official/cloudcost/internal/interactive"
	"github.com/Anoop-v-official/cloudcost/internal/models"
	"github.com/Anoop-v-official/cloudcost/internal/reporter"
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

	findingsRaw, coverage := engine.Run(ctx, cfg, engine.Options{
		Regions: regions, Cost: runCost, Security: runSecurity,
		SnapshotAge: snapshotAge, AMIAge: amiAge,
		Progress: func(stage string) { fmt.Printf("    🔎 %s...\n", stage) },
	})
	c := struct {
		findings []models.Finding
		coverage []models.CoverageEntry
	}{findingsRaw, coverage}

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
