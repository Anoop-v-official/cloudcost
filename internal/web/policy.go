package web

import (
	"encoding/json"
	"fmt"
	"sort"
)

// Read-only actions for cost + security checks. A test asserts this list is
// a superset of iam-policy.json + iam-policy-security.json so the web
// download cannot drift behind the CLI policies.
var readOnlyActions = []string{
	"acm:DescribeCertificate", "acm:ListCertificates",
	"cloudtrail:DescribeTrails",
	"cloudwatch:GetMetricStatistics",
	"config:DescribeConfigurationRecorders",
	"ec2:DescribeAddresses", "ec2:DescribeFlowLogs", "ec2:DescribeImages",
	"ec2:DescribeInstances", "ec2:DescribeNatGateways",
	"ec2:DescribeSecurityGroups", "ec2:DescribeSnapshotAttribute",
	"ec2:DescribeSnapshots", "ec2:DescribeVolumes", "ec2:DescribeVpcs",
	"eks:DescribeCluster", "eks:DescribeNodegroup", "eks:ListClusters", "eks:ListNodegroups",
	"elasticache:DescribeCacheClusters",
	"elasticloadbalancing:DescribeLoadBalancers",
	"elasticloadbalancing:DescribeTargetGroups",
	"elasticloadbalancing:DescribeTargetHealth",
	"guardduty:ListDetectors",
	"iam:GetAccountSummary", "iam:GetLoginProfile", "iam:ListAccessKeys",
	"iam:ListAttachedUserPolicies", "iam:ListMFADevices", "iam:ListUsers",
	"kms:DescribeKey", "kms:GetKeyRotationStatus", "kms:ListKeys",
	"lambda:ListFunctions",
	"logs:DescribeLogGroups",
	"rds:DescribeDBClusters", "rds:DescribeDBInstances",
	"s3:GetBucketLifecycleConfiguration", "s3:GetBucketLocation",
	"s3:GetBucketPolicyStatus", "s3:GetBucketVersioning",
	"s3:GetLifecycleConfiguration", "s3:GetPublicAccessBlock", "s3:ListAllMyBuckets",
	"securityhub:DescribeHub",
	"sts:GetCallerIdentity",
}

func combinedPolicyJSON() ([]byte, error) {
	actions := append([]string(nil), readOnlyActions...)
	sort.Strings(actions)
	doc := map[string]any{
		"Version": "2012-10-17",
		"Statement": []map[string]any{{
			"Sid": "CloudCostReadOnly", "Effect": "Allow",
			"Action": actions, "Resource": "*",
		}},
	}
	return json.MarshalIndent(doc, "", "  ")
}

// cloudFormationTemplate creates the read-only role in the customer's
// account, trusting the CloudCost server principal with their ExternalId.
func cloudFormationTemplate(principalARN, externalID string) string {
	if principalARN == "" {
		principalARN = "arn:aws:iam::CLOUDCOST_ACCOUNT_ID:role/CloudCostServer"
	}
	policy, _ := combinedPolicyJSON()
	return fmt.Sprintf(`AWSTemplateFormatVersion: '2010-09-09'
Description: CloudCost read-only audit role (cost + security). No write permissions.
Parameters:
  ExternalId:
    Type: String
    Default: %s
    Description: Your unique CloudCost ExternalId. Do not share it.
Resources:
  CloudCostReadOnlyRole:
    Type: AWS::IAM::Role
    Properties:
      RoleName: CloudCostReadOnly
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              AWS: %s
            Action: sts:AssumeRole
            Condition:
              StringEquals:
                sts:ExternalId: !Ref ExternalId
      Policies:
        - PolicyName: CloudCostReadOnly
          PolicyDocument: %s
Outputs:
  RoleArn:
    Description: Paste this ARN back into CloudCost
    Value: !GetAtt CloudCostReadOnlyRole.Arn
`, externalID, principalARN, indentJSON(string(policy), "            "))
}

func indentJSON(s, prefix string) string {
	out := ""
	for i, line := range splitLines(s) {
		if i > 0 {
			out += "\n" + prefix
		}
		out += line
	}
	return out
}

func splitLines(s string) []string {
	var lines []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			lines = append(lines, s[start:i])
			start = i + 1
		}
	}
	return append(lines, s[start:])
}
