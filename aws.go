package main

import (
	"context"
	"time"

	aws_ "github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
)

const (
	MFAPrefix = "arn:aws:iam::"

	DefaultSessionName = "cli"

	// fallbackRegion is used when neither the profile nor the environment sets a region,
	// sdk v2 has no global endpoint fallback and fails without one.
	fallbackRegion = "us-east-1"
)

type GetMFASessionInput struct {
	// Profile name without mfa
	Profile         string
	SerialNumber    string
	DurationSeconds int64
	Code            string
}

type GetAssumeRoleRoleInput struct {
	// SourceProfile name of original profile name
	SourceProfile   string
	AssumeRoleArn   string
	SerialNumber    string
	DurationSeconds int64
	Code            string
	// Policy is an optional session policy document in json
	Policy string
	// PolicyArns are optional managed policy arns used as session policies
	PolicyArns []string
	// SessionName is the role session name, DefaultSessionName if empty
	SessionName string
}

type AWS interface {
	// GetMFAString get mfa string with 1.5 seconds timeout.
	// GetMFAString is only used for completion.
	//
	// It get mfa information by calling aws api of this session,
	// which requires permission `iam:ListMFADevices` to
	// at least Resource `arn:aws:iam::*:user/${aws:username}` (your own user)
	// with timeout 1.5 second, if timeout, it returns fix prefix "arn:aws:iam::"
	GetMFAString(profile string) string

	GetMFASession(input *GetMFASessionInput) (*SessionCredential, error)
	GetAssumeRoleSession(input *GetAssumeRoleRoleInput) (*SessionCredential, error)
}

type AWSImpl struct {
}

func loadAWSConfig(ctx context.Context, profile string) (aws_.Config, error) {
	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithSharedConfigProfile(profile))
	if err != nil {
		return cfg, err
	}
	if cfg.Region == "" {
		cfg.Region = fallbackRegion
	}
	return cfg, nil
}

func (s AWSImpl) GetMFAString(profile string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()

	cfg, err := loadAWSConfig(ctx, profile)
	if err != nil {
		return MFAPrefix
	}
	res, err := iam.NewFromConfig(cfg).ListMFADevices(ctx, &iam.ListMFADevicesInput{})
	if err != nil || len(res.MFADevices) == 0 || res.MFADevices[0].SerialNumber == nil {
		return MFAPrefix
	}
	return *res.MFADevices[0].SerialNumber
}

func (s AWSImpl) GetMFASession(input *GetMFASessionInput) (*SessionCredential, error) {
	ctx := context.Background()
	cfg, err := loadAWSConfig(ctx, input.Profile)
	if err != nil {
		return nil, err
	}

	output, err := sts.NewFromConfig(cfg).GetSessionToken(ctx, &sts.GetSessionTokenInput{
		DurationSeconds: aws_.Int32(int32(input.DurationSeconds)),
		SerialNumber:    aws_.String(input.SerialNumber),
		TokenCode:       aws_.String(input.Code),
	})
	if err != nil {
		return nil, err
	}
	return &SessionCredential{
		AccessKey:    aws_.ToString(output.Credentials.AccessKeyId),
		SecretKey:    aws_.ToString(output.Credentials.SecretAccessKey),
		SessionToken: aws_.ToString(output.Credentials.SessionToken),
		Expiration:   aws_.ToTime(output.Credentials.Expiration),
	}, nil
}

func (s AWSImpl) GetAssumeRoleSession(input *GetAssumeRoleRoleInput) (*SessionCredential, error) {
	ctx := context.Background()
	cfg, err := loadAWSConfig(ctx, input.SourceProfile)
	if err != nil {
		return nil, err
	}

	sessionName := input.SessionName
	if sessionName == "" {
		sessionName = DefaultSessionName
	}
	assumeRoleInput := &sts.AssumeRoleInput{
		DurationSeconds: aws_.Int32(int32(input.DurationSeconds)),
		RoleArn:         &input.AssumeRoleArn,
		RoleSessionName: &sessionName,
	}
	if input.Policy != "" {
		assumeRoleInput.Policy = &input.Policy
	}
	for i := range input.PolicyArns {
		assumeRoleInput.PolicyArns = append(assumeRoleInput.PolicyArns, ststypes.PolicyDescriptorType{Arn: &input.PolicyArns[i]})
	}
	if input.SerialNumber != "" {
		assumeRoleInput.SerialNumber = &input.SerialNumber
		assumeRoleInput.TokenCode = &input.Code
	}
	output, err := sts.NewFromConfig(cfg).AssumeRole(ctx, assumeRoleInput)
	if err != nil {
		return nil, err
	}
	cred := &SessionCredential{
		AccessKey:    aws_.ToString(output.Credentials.AccessKeyId),
		SecretKey:    aws_.ToString(output.Credentials.SecretAccessKey),
		SessionToken: aws_.ToString(output.Credentials.SessionToken),
		Expiration:   aws_.ToTime(output.Credentials.Expiration),
	}
	if u := output.AssumedRoleUser; u != nil {
		cred.AssumedRoleUser = &AssumedRoleUser{
			AssumedRoleId: aws_.ToString(u.AssumedRoleId),
			Arn:           aws_.ToString(u.Arn),
		}
	}
	return cred, nil
}
