package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	conf := `[profile test-mfa]
mfa_serial = arn:mfa
duration = 43200

[profile test-role]
mfa_serial = arn:mfa
duration = 3600
c_source_profile = test-mfa
c_role_arn = arn:aws:iam::123456789012:role/dummy
`
	cred := `[test-mfa_no_mfa]
aws_access_key_id = ORIGIN_KEY_ID
aws_secret_access_key = ORIGIN_SECRET

[test-mfa]
aws_access_key_id = SESSION_KEY_ID
aws_secret_access_key = SESSION_SECRET
aws_session_token = SESSION_TOKEN
`
	assert.NoError(t, os.WriteFile(filepath.Join(dir, configFile_), []byte(conf), 0600))
	assert.NoError(t, os.WriteFile(filepath.Join(dir, credentialsFile_), []byte(cred), 0600))

	oldPath, oldDebugging, oldIn := awsFoldPath, debugging, stdin
	awsFoldPath, debugging = dir, false
	stdin = strings.NewReader("123456\n")
	t.Cleanup(func() {
		awsFoldPath, debugging, stdin = oldPath, oldDebugging, oldIn
	})
	return dir
}

func expectRoleLogin(t *testing.T, policy string, sessionName string) {
	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)
	m := NewMockAWS(ctrl)
	m.EXPECT().GetAssumeRoleSession(gomock.Any()).DoAndReturn(func(input *GetAssumeRoleRoleInput) (*SessionCredential, error) {
		assert.Equal(t, policy, input.Policy)
		assert.Equal(t, sessionName, input.SessionName)
		assert.Equal(t, "123456", input.Code)
		return &SessionCredential{
			AccessKey:    "ROLE_KEY_ID",
			SecretKey:    "ROLE_SECRET",
			SessionToken: "ROLE_SESSION_TOKEN",
		}, nil
	})
	aws = m
}

const testPolicy = `{
	"Version": "2012-10-17",
	"Statement": [{"Effect": "Allow", "Action": "s3:Get*", "Resource": "*"}]
}`
const testPolicyCompact = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:Get*","Resource":"*"}]}`

func TestRoleLoginDefaultSession(t *testing.T) {
	dir := useTempAWSFolder(t)
	expectRoleLogin(t, "", DefaultSessionName)

	executor([]string{"aws-login", "-p", "test-role"})

	out := NewConfig(dir)
	assert.Equal(t, "ROLE_KEY_ID", out.Cred.Section("test-role").Key("aws_access_key_id").String())
}

func TestRoleLoginPolicyFile(t *testing.T) {
	dir := useTempAWSFolder(t)
	policyPath := filepath.Join(dir, "policy.json")
	assert.NoError(t, os.WriteFile(policyPath, []byte(testPolicy), 0600))
	expectRoleLogin(t, testPolicyCompact, "audit")

	executor([]string{"aws-login", "-p", "test-role", "--policy", policyPath, "--name", "audit"})

	out := NewConfig(dir)
	assert.Equal(t, "ROLE_SESSION_TOKEN", out.Cred.Section("test-role").Key("aws_session_token").String())
}

type fakeTTY struct {
	io.Reader
	io.Writer
}

func (fakeTTY) Close() error { return nil }

func TestRoleLoginPolicyStdin(t *testing.T) {
	dir := useTempAWSFolder(t)
	stdin = strings.NewReader(testPolicy)
	oldTTY := openTTY
	t.Cleanup(func() { openTTY = oldTTY })
	openTTY = func() (io.ReadWriteCloser, error) {
		return fakeTTY{strings.NewReader("123456\n"), io.Discard}, nil
	}
	expectRoleLogin(t, testPolicyCompact, DefaultSessionName)

	executor([]string{"aws-login", "-p", "test-role", "--policy", "-"})

	out := NewConfig(dir)
	assert.Equal(t, "ROLE_KEY_ID", out.Cred.Section("test-role").Key("aws_access_key_id").String())
}
