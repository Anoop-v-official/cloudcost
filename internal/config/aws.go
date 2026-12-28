package config

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// LoadAWSConfig loads AWS configuration with optional profile and cross-account role.
func LoadAWSConfig(ctx context.Context, profile, region, roleARN string) (aws.Config, error) {
	return LoadAWSConfigExternal(ctx, profile, region, roleARN, "")
}

// LoadAWSConfigExternal additionally passes an ExternalId when assuming a
// cross-account role. The web app generates one ExternalId per connection so
// a leaked role ARN alone cannot be used by another CloudCost tenant
// (confused-deputy protection).
func LoadAWSConfigExternal(ctx context.Context, profile, region, roleARN, externalID string) (aws.Config, error) {
	var opts []func(*awsconfig.LoadOptions) error

	if profile != "" {
		opts = append(opts, awsconfig.WithSharedConfigProfile(profile))
	}
	if region != "" {
		opts = append(opts, awsconfig.WithRegion(region))
	}

	cfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return aws.Config{}, fmt.Errorf("failed to load AWS config: %w", err)
	}

	// If a role ARN is provided, assume the cross-account role
	if roleARN != "" {
		stsClient := sts.NewFromConfig(cfg)
		var roleOpts []func(*stscreds.AssumeRoleOptions)
		if externalID != "" {
			roleOpts = append(roleOpts, func(o *stscreds.AssumeRoleOptions) {
				o.ExternalID = aws.String(externalID)
			})
		}
		creds := stscreds.NewAssumeRoleProvider(stsClient, roleARN, roleOpts...)
		cfg.Credentials = aws.NewCredentialsCache(creds)
	}

	return cfg, nil
}

// GetAccountID retrieves the current AWS account ID
func GetAccountID(ctx context.Context, cfg aws.Config) (string, error) {
	stsClient := sts.NewFromConfig(cfg)
	identity, err := stsClient.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return "", fmt.Errorf("failed to get account ID: %w", err)
	}
	return *identity.Account, nil
}

// GetAllRegions returns commonly used AWS regions to scan
func GetAllRegions() []string {
	return []string{
		"us-east-1",
		"us-east-2",
		"us-west-1",
		"us-west-2",
		"ap-south-1",
		"ap-southeast-1",
		"ap-southeast-2",
		"ap-northeast-1",
		"eu-west-1",
		"eu-central-1",
	}
}
