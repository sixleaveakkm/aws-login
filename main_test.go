package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/assert"
	"gopkg.in/ini.v1"
)

func setAWSFolderTest() {
	awsFoldPath = "./test_resource"
}

func TestMain(m *testing.M) {
	ini.PrettyEqual = true
	ini.PrettyFormat = false
	debugging = true
	setAWSFolderTest()
	os.Exit(m.Run())
}

func TestConfigMFA(t *testing.T) {
	// test config mfa success
	args := []string{"aws-login", "config", "mfa", "-p", "user-profile", "-n", "arn"}
	executor(args)
	outConfig := NewConfig(filepath.Join(debugAwsFolderPath, "output"))
	fmt.Println(outConfig.Conf.Section("user-profile").Key("mfa_serial").String())
	assert.Equal(t, "arn", outConfig.Conf.Section("user-profile").Key("mfa_serial").String())
	assert.Equal(t, "43200", outConfig.Conf.Section("user-profile").Key("duration").String())
	assert.Equal(t, "DEFAULT_KEY_ID", outConfig.Cred.Section("user-profile_no_mfa").Key("aws_access_key_id").String())

	// test config mfa override
	args = []string{"aws-login", "config", "mfa", "-p", "profile-exist", "-n", "arn:another", "-t", "30000"}
	executor(args)
	outConfig = NewConfig(filepath.Join(debugAwsFolderPath, "output"))
	assert.Equal(t, "arn:another", outConfig.Conf.Section("profile-exist").Key("mfa_serial").String())
	assert.Equal(t, "30000", outConfig.Conf.Section("profile-exist").Key("duration").String())
}

func TestMFALogin(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	m := NewMockAWS(ctrl)
	m.EXPECT().GetMFASession(gomock.Any()).Return(&SessionCredential{
		AccessKey:    "MFA_KEY_ID",
		SecretKey:    "MFA_SECRET",
		SessionToken: "MFA_SESSION_TOKEN",
	}, nil)
	aws = m

	stdin = strings.NewReader("123456\n")
	args := []string{"aws-login", "-p", "dummy", "-d"}
	executor(args)
	outConfig := NewConfig(filepath.Join(debugAwsFolderPath, "output"))
	assert.Equal(t, "MFA_KEY_ID",
		outConfig.Cred.Section("dummy").Key("aws_access_key_id").String())
	assert.Equal(t, "MFA_SESSION_TOKEN",
		outConfig.Cred.Section("dummy").Key("aws_session_token").String())

	assert.Equal(t, "MFA_KEY_ID",
		outConfig.Cred.Section("default").Key("aws_access_key_id").String())
	assert.Equal(t, "MFA_SESSION_TOKEN",
		outConfig.Cred.Section("default").Key("aws_session_token").String())
}

func TestConfigRole(t *testing.T) {
	// test config mfa success
	args := []string{"aws-login", "config", "role", "-p", "user-role", "-s", "user-profile", "-n", "arn", "-r", "arn:dummy-role"}
	executor(args)
	outConfig := NewConfig(filepath.Join(debugAwsFolderPath, "output"))
	assert.Equal(t, "arn", outConfig.Conf.Section("user-role").Key("mfa_serial").String())
	assert.Equal(t, "43200", outConfig.Conf.Section("user-role").Key("duration").String())
	assert.Equal(t, "arn:dummy-role", outConfig.Conf.Section("user-role").Key("role_arn").String())
	assert.Equal(t, "arn", outConfig.Conf.Section("user-role").Key("mfa_serial").String())
}

func TestRoleLogin(t *testing.T) {
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	m := NewMockAWS(ctrl)
	m.EXPECT().GetAssumeRoleSession(gomock.Any()).Return(&SessionCredential{
		AccessKey:    "MFA_KEY_ID",
		SecretKey:    "MFA_SECRET",
		SessionToken: "MFA_SESSION_TOKEN",
	}, nil)
	aws = m

	stdin = strings.NewReader("123456\n")
	args := []string{"aws-login", "-p", "user-role-2", "-d"}
	executor(args)
	outConfig := NewConfig(filepath.Join(debugAwsFolderPath, "output"))
	assert.Equal(t, "MFA_KEY_ID",
		outConfig.Cred.Section("user-role-2").Key("aws_access_key_id").String())
	assert.Equal(t, "MFA_SESSION_TOKEN",
		outConfig.Cred.Section("user-role-2").Key("aws_session_token").String())

	assert.Equal(t, "MFA_KEY_ID",
		outConfig.Cred.Section("default").Key("aws_access_key_id").String())
	assert.Equal(t, "MFA_SESSION_TOKEN",
		outConfig.Cred.Section("default").Key("aws_session_token").String())
}

func Test_isSixDigit(t *testing.T) {
	tests := []struct {
		name string
		code string
		want bool
	}{
		{
			"match",
			"111111",
			true,
		},
		{
			"match",
			"123456",
			true,
		},
		{
			"not match",
			"12345",
			false,
		},
		{
			"not match",
			"1234567",
			false,
		},
		{
			"not match",
			"assdfe",
			false,
		},
		{
			"not match",
			"asss",
			false,
		},
		{
			"not match",
			"",
			false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isSixDigit(tt.code); got != tt.want {
				t.Errorf("isSixDigit(%s) = %v, want %v", tt.code, got, tt.want)
			}
		})
	}
}

// useTempAWSFolder points the aws folder to a temp folder holding a mfa profile and a role profile
func useTempAWSFolder(t *testing.T) string {
	dir := t.TempDir()
	conf := `[profile json-mfa]
mfa_serial = arn:mfa
duration = 43200

[profile json-role]
mfa_serial = arn:mfa
duration = 3600
c_source_profile = json-mfa
c_role_arn = arn:aws:iam::123456789012:role/dummy
`
	cred := `[json-mfa_no_mfa]
aws_access_key_id = ORIGIN_KEY_ID
aws_secret_access_key = ORIGIN_SECRET

[json-mfa]
aws_access_key_id = SESSION_KEY_ID
aws_secret_access_key = SESSION_SECRET
aws_session_token = SESSION_TOKEN
`
	assert.NoError(t, os.WriteFile(filepath.Join(dir, configFile_), []byte(conf), 0600))
	assert.NoError(t, os.WriteFile(filepath.Join(dir, credentialsFile_), []byte(cred), 0600))

	oldPath, oldDebugging, oldOut := awsFoldPath, debugging, stdout
	awsFoldPath, debugging = dir, false
	stdin = strings.NewReader("123456\n")
	t.Cleanup(func() {
		awsFoldPath, debugging, stdout = oldPath, oldDebugging, oldOut
	})
	return dir
}

func TestRoleLoginJSON(t *testing.T) {
	dir := useTempAWSFolder(t)
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	m := NewMockAWS(ctrl)
	m.EXPECT().GetAssumeRoleSession(gomock.Any()).Return(&SessionCredential{
		AccessKey:    "ROLE_KEY_ID",
		SecretKey:    "ROLE_SECRET",
		SessionToken: "ROLE_SESSION_TOKEN",
		Expiration:   time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC),
		AssumedRoleUser: &AssumedRoleUser{
			AssumedRoleId: "AROAEXAMPLE:cli",
			Arn:           "arn:aws:sts::123456789012:assumed-role/dummy/cli",
		},
	}, nil)
	aws = m

	var buf bytes.Buffer
	stdout = &buf
	credBefore, _ := os.ReadFile(filepath.Join(dir, credentialsFile_))

	executor([]string{"aws-login", "-p", "json-role", "--json"})

	assert.JSONEq(t, `{
		"Credentials": {
			"AccessKeyId": "ROLE_KEY_ID",
			"SecretAccessKey": "ROLE_SECRET",
			"SessionToken": "ROLE_SESSION_TOKEN",
			"Expiration": "2026-11-30T12:00:00Z"
		},
		"AssumedRoleUser": {
			"AssumedRoleId": "AROAEXAMPLE:cli",
			"Arn": "arn:aws:sts::123456789012:assumed-role/dummy/cli"
		}
	}`, buf.String())

	credAfter, _ := os.ReadFile(filepath.Join(dir, credentialsFile_))
	assert.Equal(t, string(credBefore), string(credAfter))
}

func TestMFALoginJSON(t *testing.T) {
	dir := useTempAWSFolder(t)
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	m := NewMockAWS(ctrl)
	m.EXPECT().GetMFASession(gomock.Any()).Return(&SessionCredential{
		AccessKey:    "MFA_KEY_ID",
		SecretKey:    "MFA_SECRET",
		SessionToken: "MFA_SESSION_TOKEN",
		Expiration:   time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC),
	}, nil)
	aws = m

	var buf bytes.Buffer
	stdout = &buf
	credBefore, _ := os.ReadFile(filepath.Join(dir, credentialsFile_))

	executor([]string{"aws-login", "-p", "json-mfa", "--json"})

	assert.JSONEq(t, `{
		"Credentials": {
			"AccessKeyId": "MFA_KEY_ID",
			"SecretAccessKey": "MFA_SECRET",
			"SessionToken": "MFA_SESSION_TOKEN",
			"Expiration": "2026-11-30T12:00:00Z"
		}
	}`, buf.String())

	credAfter, _ := os.ReadFile(filepath.Join(dir, credentialsFile_))
	assert.Equal(t, string(credBefore), string(credAfter))
}
