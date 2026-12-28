package scanner

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"github.com/aws/aws-sdk-go-v2/service/configservice"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/guardduty"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/securityhub"

	"github.com/Anoop-v-official/cloudcost/internal/models"
)

// SecurityScanner runs read-only misconfiguration checks. Regional checks
// run per region; global checks (IAM, S3, CloudTrail) run once via
// ScanGlobal. Every sub-check reports coverage so a permission failure is
// visible instead of looking like a clean account.
type SecurityScanner struct {
	cfg    aws.Config
	region string
}

func NewSecurityScanner(cfg aws.Config, region string) *SecurityScanner {
	cfg.Region = region
	return &SecurityScanner{cfg: cfg, region: region}
}

type checkFunc func(ctx context.Context) ([]models.Finding, error)

func runChecks(ctx context.Context, region string, checks map[string]checkFunc, order []string) ([]models.Finding, []models.CoverageEntry) {
	var findings []models.Finding
	var coverage []models.CoverageEntry
	for _, name := range order {
		found, err := checks[name](ctx)
		entry := models.CoverageEntry{Scanner: "security:" + name, Region: region, Status: "scanned", Findings: len(found)}
		if err != nil {
			entry.Status = "failed"
			entry.Error = err.Error()
			entry.Findings = 0
		} else {
			findings = append(findings, found...)
		}
		coverage = append(coverage, entry)
	}
	return findings, coverage
}

func (s *SecurityScanner) finding(id string, rt models.ResourceType, resourceID, name string,
	sev models.Severity, title, desc, evidence, remediation, cli string, refs ...string) models.Finding {
	return models.Finding{
		ID: id, Category: models.FindingSecurity, ResourceType: rt,
		ResourceID: resourceID, ResourceName: name, Region: s.region,
		Severity: sev, Title: title, Description: desc, Evidence: evidence,
		Remediation: remediation, Action: remediation, CLICommand: cli,
		References: refs, ScannedAt: time.Now(),
	}
}

// ScanRegion runs the regional security checks.
func (s *SecurityScanner) ScanRegion(ctx context.Context) ([]models.Finding, []models.CoverageEntry) {
	checks := map[string]checkFunc{
		"security-groups":  s.checkSecurityGroups,
		"ebs-encryption":   s.checkEBSEncryption,
		"public-snapshots": s.checkPublicSnapshots,
		"rds":              s.checkRDS,
		"imdsv1":           s.checkIMDSv1,
		"vpc-flow-logs":    s.checkVPCFlowLogs,
		"kms-rotation":     s.checkKMSRotation,
		"acm-expiry":       s.checkACMExpiry,
		"guardduty":        s.checkGuardDuty,
		"securityhub":      s.checkSecurityHub,
		"aws-config":       s.checkAWSConfig,
	}
	order := []string{"security-groups", "ebs-encryption", "public-snapshots", "rds",
		"imdsv1", "vpc-flow-logs", "kms-rotation", "acm-expiry", "guardduty",
		"securityhub", "aws-config"}
	return runChecks(ctx, s.region, checks, order)
}

// ScanGlobal runs account-global checks once: IAM, S3 public access and
// CloudTrail. Call it a single time regardless of region count.
func (s *SecurityScanner) ScanGlobal(ctx context.Context) ([]models.Finding, []models.CoverageEntry) {
	checks := map[string]checkFunc{
		"iam":        s.checkIAM,
		"s3-public":  s.checkS3Public,
		"cloudtrail": s.checkCloudTrail,
	}
	return runChecks(ctx, "global", checks, []string{"iam", "s3-public", "cloudtrail"})
}

func (s *SecurityScanner) checkSecurityGroups(ctx context.Context) ([]models.Finding, error) {
	client := ec2.NewFromConfig(s.cfg)
	var findings []models.Finding
	paginator := ec2.NewDescribeSecurityGroupsPaginator(client, &ec2.DescribeSecurityGroupsInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, sg := range page.SecurityGroups {
			for _, perm := range sg.IpPermissions {
				open := false
				for _, r := range perm.IpRanges {
					if strVal(r.CidrIp) == "0.0.0.0/0" {
						open = true
					}
				}
				for _, r := range perm.Ipv6Ranges {
					if strVal(r.CidrIpv6) == "::/0" {
						open = true
					}
				}
				if !open {
					continue
				}
				proto := strVal(perm.IpProtocol)
				if proto != "tcp" && proto != "-1" && proto != "all" {
					continue
				}
				for _, port := range OpenSensitivePorts(perm.FromPort, perm.ToPort) {
					findings = append(findings, s.finding(
						fmt.Sprintf("sg-open-%s-%d", strVal(sg.GroupId), port),
						models.ResourceSecurityGroup, strVal(sg.GroupId), strVal(sg.GroupName),
						SecurityGroupSeverity(port),
						fmt.Sprintf("%s port %d open to the internet (%s)", SensitivePorts[port], port, strVal(sg.GroupName)),
						"Anyone on the internet can reach this port. Restrict it to known IPs, a VPN, or a bastion.",
						fmt.Sprintf("security group %s allows 0.0.0.0/0 (or ::/0) to port %d", strVal(sg.GroupId), port),
						"Remove the 0.0.0.0/0 rule; allow only trusted source IPs.",
						fmt.Sprintf("aws ec2 revoke-security-group-ingress --group-id %s --protocol tcp --port %d --cidr 0.0.0.0/0 --region %s",
							strVal(sg.GroupId), port, s.region),
						"CIS AWS Foundations 5.2/5.3", "AWS FSBP EC2.19",
					))
				}
			}
		}
	}
	return findings, nil
}

func (s *SecurityScanner) checkEBSEncryption(ctx context.Context) ([]models.Finding, error) {
	client := ec2.NewFromConfig(s.cfg)
	var findings []models.Finding
	paginator := ec2.NewDescribeVolumesPaginator(client, &ec2.DescribeVolumesInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, vol := range page.Volumes {
			if boolVal(vol.Encrypted) {
				continue
			}
			findings = append(findings, s.finding(
				"ebs-unencrypted-"+strVal(vol.VolumeId),
				models.ResourceEBSVolume, strVal(vol.VolumeId), strVal(vol.VolumeId),
				models.SeverityHigh,
				fmt.Sprintf("Unencrypted EBS volume %s", strVal(vol.VolumeId)),
				"Data at rest is not encrypted. Snapshot, copy with encryption, and replace the volume.",
				fmt.Sprintf("volume %s Encrypted=false", strVal(vol.VolumeId)),
				"Enable EBS encryption by default and replace unencrypted volumes with encrypted copies.",
				fmt.Sprintf("aws ec2 enable-ebs-encryption-by-default --region %s", s.region),
				"CIS AWS Foundations 2.2.1", "AWS FSBP EC2.7",
			))
		}
	}
	return findings, nil
}

func (s *SecurityScanner) checkPublicSnapshots(ctx context.Context) ([]models.Finding, error) {
	client := ec2.NewFromConfig(s.cfg)
	var findings []models.Finding
	paginator := ec2.NewDescribeSnapshotsPaginator(client, &ec2.DescribeSnapshotsInput{
		OwnerIds: []string{"self"},
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, snap := range page.Snapshots {
			attr, err := client.DescribeSnapshotAttribute(ctx, &ec2.DescribeSnapshotAttributeInput{
				SnapshotId: snap.SnapshotId,
				Attribute:  ec2types.SnapshotAttributeNameCreateVolumePermission,
			})
			if err != nil {
				continue // per-snapshot failure should not fail the whole check
			}
			for _, perm := range attr.CreateVolumePermissions {
				if string(perm.Group) != "all" {
					continue
				}
				findings = append(findings, s.finding(
					"ebs-snapshot-public-"+strVal(snap.SnapshotId),
					models.ResourceEBSSnapshot, strVal(snap.SnapshotId), strVal(snap.SnapshotId),
					models.SeverityCritical,
					fmt.Sprintf("EBS snapshot %s is public", strVal(snap.SnapshotId)),
					"Any AWS account can create a volume from this snapshot and read its data.",
					"CreateVolumePermission includes group 'all'",
					"Remove public sharing from the snapshot immediately.",
					fmt.Sprintf("aws ec2 modify-snapshot-attribute --snapshot-id %s --attribute createVolumePermission --operation-type remove --group-names all --region %s",
						strVal(snap.SnapshotId), s.region),
					"AWS FSBP EC2.1",
				))
			}
		}
	}
	return findings, nil
}

func (s *SecurityScanner) checkRDS(ctx context.Context) ([]models.Finding, error) {
	client := rds.NewFromConfig(s.cfg)
	var findings []models.Finding
	paginator := rds.NewDescribeDBInstancesPaginator(client, &rds.DescribeDBInstancesInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, db := range page.DBInstances {
			id := strVal(db.DBInstanceIdentifier)
			if boolVal(db.PubliclyAccessible) {
				findings = append(findings, s.finding(
					"rds-public-"+id, models.ResourceRDS, id, id,
					models.SeverityCritical,
					fmt.Sprintf("RDS instance %s is publicly accessible", id),
					"The database endpoint resolves publicly; only security groups stand between it and the internet.",
					"PubliclyAccessible=true",
					"Move the instance to private subnets and set PubliclyAccessible=false.",
					fmt.Sprintf("aws rds modify-db-instance --db-instance-identifier %s --no-publicly-accessible --apply-immediately --region %s", id, s.region),
					"CIS AWS Foundations 2.3.1", "AWS FSBP RDS.2",
				))
			}
			if !boolVal(db.StorageEncrypted) {
				findings = append(findings, s.finding(
					"rds-unencrypted-"+id, models.ResourceRDS, id, id,
					models.SeverityHigh,
					fmt.Sprintf("RDS instance %s storage is unencrypted", id),
					"Database storage and automated backups are not encrypted at rest.",
					"StorageEncrypted=false",
					"Snapshot, copy with encryption enabled, and restore to an encrypted instance.",
					fmt.Sprintf("# aws rds copy-db-snapshot with --kms-key-id, then restore from the encrypted copy (%s)", id),
					"CIS AWS Foundations 2.3.2", "AWS FSBP RDS.3",
				))
			}
		}
	}
	return findings, nil
}

func (s *SecurityScanner) checkIMDSv1(ctx context.Context) ([]models.Finding, error) {
	client := ec2.NewFromConfig(s.cfg)
	var findings []models.Finding
	paginator := ec2.NewDescribeInstancesPaginator(client, &ec2.DescribeInstancesInput{
		Filters: []ec2types.Filter{{Name: aws.String("instance-state-name"),
			Values: []string{"pending", "running", "stopping", "stopped"}}},
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, res := range page.Reservations {
			for _, inst := range res.Instances {
				if inst.MetadataOptions != nil &&
					inst.MetadataOptions.HttpTokens == ec2types.HttpTokensStateRequired {
					continue
				}
				id := strVal(inst.InstanceId)
				findings = append(findings, s.finding(
					"imdsv1-"+id, models.ResourceEC2Instance, id, id,
					models.SeverityHigh,
					fmt.Sprintf("EC2 instance %s allows IMDSv1", id),
					"IMDSv1 lets SSRF flaws steal instance credentials. Require IMDSv2 session tokens.",
					"MetadataOptions.HttpTokens is not 'required'",
					"Set HttpTokens=required (IMDSv2 only).",
					fmt.Sprintf("aws ec2 modify-instance-metadata-options --instance-id %s --http-tokens required --region %s", id, s.region),
					"AWS FSBP EC2.8",
				))
			}
		}
	}
	return findings, nil
}

func (s *SecurityScanner) checkVPCFlowLogs(ctx context.Context) ([]models.Finding, error) {
	client := ec2.NewFromConfig(s.cfg)
	vpcs, err := client.DescribeVpcs(ctx, &ec2.DescribeVpcsInput{})
	if err != nil {
		return nil, err
	}
	flows, err := client.DescribeFlowLogs(ctx, &ec2.DescribeFlowLogsInput{})
	if err != nil {
		return nil, err
	}
	withLogs := map[string]bool{}
	for _, fl := range flows.FlowLogs {
		withLogs[strVal(fl.ResourceId)] = true
	}
	var findings []models.Finding
	for _, vpc := range vpcs.Vpcs {
		id := strVal(vpc.VpcId)
		if withLogs[id] {
			continue
		}
		findings = append(findings, s.finding(
			"vpc-no-flow-logs-"+id, models.ResourceVPC, id, id,
			models.SeverityMedium,
			fmt.Sprintf("VPC %s has no flow logs", id),
			"Without flow logs there is no network audit trail for incident response.",
			"no flow log with ResourceId="+id,
			"Enable VPC flow logs to CloudWatch Logs or S3.",
			fmt.Sprintf("# aws ec2 create-flow-logs --resource-type VPC --resource-ids %s --traffic-type ALL --log-destination-type cloud-watch-logs --region %s", id, s.region),
			"CIS AWS Foundations 3.9", "AWS FSBP EC2.6",
		))
	}
	return findings, nil
}

func (s *SecurityScanner) checkKMSRotation(ctx context.Context) ([]models.Finding, error) {
	client := kms.NewFromConfig(s.cfg)
	var findings []models.Finding
	paginator := kms.NewListKeysPaginator(client, &kms.ListKeysInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, key := range page.Keys {
			desc, err := client.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: key.KeyId})
			if err != nil || desc.KeyMetadata == nil {
				continue
			}
			meta := desc.KeyMetadata
			if meta.KeyManager != kmstypes.KeyManagerTypeCustomer ||
				meta.KeyState != kmstypes.KeyStateEnabled ||
				meta.KeySpec != kmstypes.KeySpecSymmetricDefault {
				continue
			}
			rot, err := client.GetKeyRotationStatus(ctx, &kms.GetKeyRotationStatusInput{KeyId: key.KeyId})
			if err != nil || rot.KeyRotationEnabled {
				continue
			}
			id := strVal(key.KeyId)
			findings = append(findings, s.finding(
				"kms-no-rotation-"+id, models.ResourceKMSKey, id, id,
				models.SeverityMedium,
				fmt.Sprintf("KMS key %s rotation is off", id),
				"Customer-managed symmetric keys should rotate automatically every year.",
				"KeyRotationEnabled=false",
				"Enable automatic key rotation.",
				fmt.Sprintf("aws kms enable-key-rotation --key-id %s --region %s", id, s.region),
				"CIS AWS Foundations 3.8", "AWS FSBP KMS.4",
			))
		}
	}
	return findings, nil
}

func (s *SecurityScanner) checkACMExpiry(ctx context.Context) ([]models.Finding, error) {
	client := acm.NewFromConfig(s.cfg)
	var findings []models.Finding
	paginator := acm.NewListCertificatesPaginator(client, &acm.ListCertificatesInput{})
	now := time.Now()
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, summary := range page.CertificateSummaryList {
			desc, err := client.DescribeCertificate(ctx, &acm.DescribeCertificateInput{
				CertificateArn: summary.CertificateArn,
			})
			if err != nil || desc.Certificate == nil || desc.Certificate.NotAfter == nil {
				continue
			}
			cert := desc.Certificate
			if string(cert.Status) != "ISSUED" || !CertExpiringSoon(*cert.NotAfter, now) {
				continue
			}
			findings = append(findings, s.finding(
				"acm-expiring-"+strVal(cert.CertificateArn),
				models.ResourceCertificate, strVal(cert.CertificateArn), strVal(cert.DomainName),
				models.SeverityHigh,
				fmt.Sprintf("Certificate for %s expires %s", strVal(cert.DomainName), cert.NotAfter.Format("2006-01-02")),
				"An expired certificate breaks HTTPS for every client. Renew or reissue now.",
				fmt.Sprintf("NotAfter=%s (within %d days)", cert.NotAfter.Format(time.RFC3339), CertExpiryWarningDays),
				"Renew the certificate; for ACM-issued certs check DNS validation records still exist.",
				fmt.Sprintf("aws acm describe-certificate --certificate-arn %s --region %s", strVal(cert.CertificateArn), s.region),
				"AWS FSBP ACM.1",
			))
		}
	}
	return findings, nil
}

func (s *SecurityScanner) serviceNotEnabled(id, name, evidence, remediation, cli string) models.Finding {
	return s.finding(id+"-"+s.region, models.ResourceAWSService, name, name,
		models.SeverityHigh,
		fmt.Sprintf("%s is not enabled in %s", name, s.region),
		evidence, evidence, remediation, cli, "CIS AWS Foundations 3.x")
}

func (s *SecurityScanner) checkGuardDuty(ctx context.Context) ([]models.Finding, error) {
	client := guardduty.NewFromConfig(s.cfg)
	out, err := client.ListDetectors(ctx, &guardduty.ListDetectorsInput{})
	if err != nil {
		return nil, err
	}
	if len(out.DetectorIds) == 0 {
		return []models.Finding{s.serviceNotEnabled("guardduty-disabled", "GuardDuty",
			"ListDetectors returned no detectors; threat detection is off.",
			"Enable GuardDuty in every region you use.",
			fmt.Sprintf("aws guardduty create-detector --enable --region %s", s.region))}, nil
	}
	return nil, nil
}

func (s *SecurityScanner) checkSecurityHub(ctx context.Context) ([]models.Finding, error) {
	client := securityhub.NewFromConfig(s.cfg)
	_, err := client.DescribeHub(ctx, &securityhub.DescribeHubInput{})
	if err == nil {
		return nil, nil
	}
	if strings.Contains(err.Error(), "not subscribed") || strings.Contains(err.Error(), "InvalidAccessException") {
		return []models.Finding{s.serviceNotEnabled("securityhub-disabled", "Security Hub",
			"DescribeHub reports Security Hub is not subscribed/enabled.",
			"Enable Security Hub with the AWS Foundational Security Best Practices standard.",
			fmt.Sprintf("aws securityhub enable-security-hub --region %s", s.region))}, nil
	}
	return nil, err
}

func (s *SecurityScanner) checkAWSConfig(ctx context.Context) ([]models.Finding, error) {
	client := configservice.NewFromConfig(s.cfg)
	out, err := client.DescribeConfigurationRecorders(ctx, &configservice.DescribeConfigurationRecordersInput{})
	if err != nil {
		return nil, err
	}
	if len(out.ConfigurationRecorders) == 0 {
		return []models.Finding{s.serviceNotEnabled("config-disabled", "AWS Config",
			"No configuration recorder exists; resource change history is not recorded.",
			"Enable AWS Config recording in every region you use.",
			fmt.Sprintf("# Set up AWS Config recorder + delivery channel in %s (console or IaC)", s.region))}, nil
	}
	return nil, nil
}

// --- Global checks ---

func (s *SecurityScanner) checkIAM(ctx context.Context) ([]models.Finding, error) {
	client := iam.NewFromConfig(s.cfg)
	var findings []models.Finding
	now := time.Now()

	summary, err := client.GetAccountSummary(ctx, &iam.GetAccountSummaryInput{})
	if err != nil {
		return nil, err
	}
	if summary.SummaryMap["AccountMFAEnabled"] == 0 {
		findings = append(findings, s.finding(
			"iam-root-no-mfa", models.ResourceIAMAccount, "root", "root",
			models.SeverityCritical, "Root account has no MFA",
			"The root user can do anything, including closing the account. Protect it with MFA and stop using it daily.",
			"AccountMFAEnabled=0", "Enable MFA on the root user.",
			"# IAM console → Security credentials → Assign MFA device (root)",
			"CIS AWS Foundations 1.5", "AWS FSBP IAM.6"))
	}
	if summary.SummaryMap["AccountAccessKeysPresent"] > 0 {
		findings = append(findings, s.finding(
			"iam-root-access-keys", models.ResourceIAMAccount, "root", "root",
			models.SeverityCritical, "Root account has access keys",
			"Root access keys are unrestricted and cannot be scoped. Delete them.",
			fmt.Sprintf("AccountAccessKeysPresent=%d", summary.SummaryMap["AccountAccessKeysPresent"]),
			"Delete root access keys; use IAM roles/users with MFA instead.",
			"# IAM console → Security credentials → Delete root access keys",
			"CIS AWS Foundations 1.4", "AWS FSBP IAM.4"))
	}

	paginator := iam.NewListUsersPaginator(client, &iam.ListUsersInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return findings, err
		}
		for _, user := range page.Users {
			name := strVal(user.UserName)
			// Console users need MFA. PasswordLastUsed or a login profile
			// indicates console access; check MFA for every user to be safe
			// only when they have used a password or have one set.
			if _, err := client.GetLoginProfile(ctx, &iam.GetLoginProfileInput{UserName: user.UserName}); err == nil {
				mfa, err := client.ListMFADevices(ctx, &iam.ListMFADevicesInput{UserName: user.UserName})
				if err == nil && len(mfa.MFADevices) == 0 {
					findings = append(findings, s.finding(
						"iam-user-no-mfa-"+name, models.ResourceIAMUser, name, name,
						models.SeverityHigh,
						fmt.Sprintf("IAM user %s has console access without MFA", name),
						"A leaked password alone gives console access to this user.",
						"login profile exists, MFADevices is empty",
						"Require MFA for console sign-in.",
						fmt.Sprintf("# IAM console → Users → %s → Security credentials → Assign MFA", name),
						"CIS AWS Foundations 1.10", "AWS FSBP IAM.5"))
				}
			}
			keys, err := client.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: user.UserName})
			if err == nil {
				for _, key := range keys.AccessKeyMetadata {
					if key.Status == iamtypes.StatusTypeActive && key.CreateDate != nil &&
						AccessKeyTooOld(*key.CreateDate, now) {
						findings = append(findings, s.finding(
							fmt.Sprintf("iam-key-old-%s-%s", name, strVal(key.AccessKeyId)),
							models.ResourceIAMUser, name, name,
							models.SeverityHigh,
							fmt.Sprintf("Access key for %s is older than %d days", name, MaxAccessKeyAgeDays),
							"Long-lived keys increase exposure if leaked. Rotate them, or move to IAM roles / Identity Center.",
							fmt.Sprintf("key %s created %s", strVal(key.AccessKeyId), key.CreateDate.Format("2006-01-02")),
							"Create a new key, update consumers, deactivate and delete the old key.",
							fmt.Sprintf("aws iam create-access-key --user-name %s", name),
							"CIS AWS Foundations 1.14", "AWS FSBP IAM.3"))
					}
				}
			}
			policies, err := client.ListAttachedUserPolicies(ctx, &iam.ListAttachedUserPoliciesInput{UserName: user.UserName})
			if err == nil {
				for _, p := range policies.AttachedPolicies {
					if strVal(p.PolicyName) == "AdministratorAccess" {
						findings = append(findings, s.finding(
							"iam-user-admin-"+name, models.ResourceIAMUser, name, name,
							models.SeverityHigh,
							fmt.Sprintf("IAM user %s has AdministratorAccess", name),
							"Full admin on a long-lived user violates least privilege.",
							"attached policy AdministratorAccess",
							"Replace with a scoped policy or an assumable role with MFA.",
							fmt.Sprintf("aws iam detach-user-policy --user-name %s --policy-arn %s", name, strVal(p.PolicyArn)),
							"AWS FSBP IAM.1"))
					}
				}
			}
		}
	}
	return findings, nil
}

func (s *SecurityScanner) checkS3Public(ctx context.Context) ([]models.Finding, error) {
	base := s3.NewFromConfig(s.cfg)
	list, err := base.ListBuckets(ctx, &s3.ListBucketsInput{})
	if err != nil {
		return nil, err
	}
	var findings []models.Finding
	for _, bucket := range list.Buckets {
		name := strVal(bucket.Name)
		region := s.bucketRegion(ctx, base, name)
		cfg := s.cfg
		cfg.Region = region
		client := s3.NewFromConfig(cfg)

		public := false
		evidence := ""
		if status, err := client.GetBucketPolicyStatus(ctx, &s3.GetBucketPolicyStatusInput{
			Bucket: bucket.Name,
		}); err == nil && status.PolicyStatus != nil && boolVal(status.PolicyStatus.IsPublic) {
			public = true
			evidence = "bucket policy IsPublic=true"
		}
		pab, pabErr := client.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: bucket.Name})
		pabMissing := pabErr != nil
		pabWeak := false
		if !pabMissing && pab.PublicAccessBlockConfiguration != nil {
			c := pab.PublicAccessBlockConfiguration
			pabWeak = !(boolVal(c.BlockPublicAcls) && boolVal(c.BlockPublicPolicy) &&
				boolVal(c.IgnorePublicAcls) && boolVal(c.RestrictPublicBuckets))
		}
		if public {
			f := s.finding("s3-public-"+name, models.ResourceS3Bucket, name, name,
				models.SeverityCritical,
				fmt.Sprintf("S3 bucket %s is public", name),
				"Anyone on the internet may read objects in this bucket.",
				evidence,
				"Enable S3 Block Public Access and remove public policy statements.",
				fmt.Sprintf("aws s3api put-public-access-block --bucket %s --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true", name),
				"CIS AWS Foundations 2.1.4", "AWS FSBP S3.8")
			f.Region = region
			findings = append(findings, f)
		} else if pabMissing || pabWeak {
			f := s.finding("s3-no-public-access-block-"+name, models.ResourceS3Bucket, name, name,
				models.SeverityMedium,
				fmt.Sprintf("S3 bucket %s lacks full Block Public Access", name),
				"Without Block Public Access, a future policy or ACL change can expose this bucket.",
				"public access block missing or not fully enabled",
				"Enable all four Block Public Access settings on the bucket.",
				fmt.Sprintf("aws s3api put-public-access-block --bucket %s --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true", name),
				"CIS AWS Foundations 2.1.4", "AWS FSBP S3.8")
			f.Region = region
			findings = append(findings, f)
		}
	}
	return findings, nil
}

func (s *SecurityScanner) bucketRegion(ctx context.Context, client *s3.Client, name string) string {
	out, err := client.GetBucketLocation(ctx, &s3.GetBucketLocationInput{Bucket: aws.String(name)})
	if err != nil {
		return s.region
	}
	loc := string(out.LocationConstraint)
	switch loc {
	case "":
		return "us-east-1"
	case "EU":
		return "eu-west-1"
	default:
		return loc
	}
}

func (s *SecurityScanner) checkCloudTrail(ctx context.Context) ([]models.Finding, error) {
	client := cloudtrail.NewFromConfig(s.cfg)
	out, err := client.DescribeTrails(ctx, &cloudtrail.DescribeTrailsInput{
		IncludeShadowTrails: aws.Bool(true),
	})
	if err != nil {
		return nil, err
	}
	// Dedupe shadow trails of the same multi-region trail.
	seen := map[string]bool{}
	var trails []struct {
		name, arn string
		multi     bool
		validate  bool
	}
	for _, t := range out.TrailList {
		arn := strVal(t.TrailARN)
		if seen[arn] {
			continue
		}
		seen[arn] = true
		trails = append(trails, struct {
			name, arn string
			multi     bool
			validate  bool
		}{strVal(t.Name), arn, boolVal(t.IsMultiRegionTrail), boolVal(t.LogFileValidationEnabled)})
	}
	if len(trails) == 0 {
		return []models.Finding{s.finding(
			"cloudtrail-missing", models.ResourceCloudTrail, "none", "none",
			models.SeverityCritical, "No CloudTrail trail exists",
			"API activity is not being recorded; incidents cannot be investigated.",
			"DescribeTrails returned no trails",
			"Create a multi-region trail with log file validation, delivered to a locked-down S3 bucket.",
			"# aws cloudtrail create-trail --name org-trail --s3-bucket-name <bucket> --is-multi-region-trail --enable-log-file-validation",
			"CIS AWS Foundations 3.1", "AWS FSBP CloudTrail.1")}, nil
	}
	var findings []models.Finding
	hasMulti := false
	for _, t := range trails {
		if t.multi {
			hasMulti = true
		}
		if !t.validate {
			findings = append(findings, s.finding(
				"cloudtrail-no-validation-"+t.name, models.ResourceCloudTrail, t.arn, t.name,
				models.SeverityMedium,
				fmt.Sprintf("CloudTrail trail %s has log validation off", t.name),
				"Without digest validation, tampered or deleted logs cannot be detected.",
				"LogFileValidationEnabled=false",
				"Enable log file validation on the trail.",
				fmt.Sprintf("aws cloudtrail update-trail --name %s --enable-log-file-validation", t.arn),
				"CIS AWS Foundations 3.2", "AWS FSBP CloudTrail.4"))
		}
	}
	if !hasMulti {
		findings = append(findings, s.finding(
			"cloudtrail-not-multi-region", models.ResourceCloudTrail, "account", "account",
			models.SeverityHigh, "No multi-region CloudTrail trail",
			"Activity in regions without a trail is invisible to audit and incident response.",
			"no trail with IsMultiRegionTrail=true",
			"Convert a trail to multi-region or create one.",
			"# aws cloudtrail update-trail --name <trail-arn> --is-multi-region-trail",
			"CIS AWS Foundations 3.1", "AWS FSBP CloudTrail.1"))
	}
	return findings, nil
}
