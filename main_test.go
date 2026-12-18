package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/assert"
	"gopkg.in/ini.v1"
)

func TestMain(m *testing.M) {
	ini.PrettyEqual = true
	ini.PrettyFormat = false
	// init points at the real ~/.aws, keep tests that skip useTempAWSFolder away from it
	dir, err := os.MkdirTemp("", "aws-login-test")
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	awsFoldPath = dir
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func TestConfigMFA(t *testing.T) {
	dir := useTempAWSFolder(t)

	executor([]string{"aws-login", "config", "mfa", "-p", "test-plain", "-n", "arn"})
	out := NewConfig(dir)
	section := out.Conf.Section("profile test-plain")
	assert.Equal(t, "arn", section.Key("mfa_serial").String())
	assert.Equal(t, "43200", section.Key("duration").String())
	assert.Equal(t, "us-east-1", section.Key("region").String())
	assert.Equal(t, "PLAIN_KEY_ID", out.Cred.Section("test-plain_no_mfa").Key("aws_access_key_id").String())

	executor([]string{"aws-login", "config", "mfa", "-p", "test-mfa", "-n", "arn:another", "-t", "30000"})
	out = NewConfig(dir)
	section = out.Conf.Section("profile test-mfa")
	assert.Equal(t, "arn:another", section.Key("mfa_serial").String())
	assert.Equal(t, "30000", section.Key("duration").String())
}

func TestMFALogin(t *testing.T) {
	dir := useTempAWSFolder(t)
	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)
	m := NewMockAWS(ctrl)
	m.EXPECT().GetMFASession(gomock.Any()).DoAndReturn(func(input *GetMFASessionInput) (*SessionCredential, error) {
		assert.Equal(t, "test-mfa_no_mfa", input.Profile)
		assert.Equal(t, "arn:mfa", input.SerialNumber)
		assert.Equal(t, "123456", input.Code)
		return &SessionCredential{
			AccessKey:    "MFA_KEY_ID",
			SecretKey:    "MFA_SECRET",
			SessionToken: "MFA_SESSION_TOKEN",
		}, nil
	})
	aws = m

	executor([]string{"aws-login", "-p", "test-mfa", "-d"})

	out := NewConfig(dir)
	for _, profile := range []string{"test-mfa", "default"} {
		assert.Equal(t, "MFA_KEY_ID", out.Cred.Section(profile).Key("aws_access_key_id").String())
		assert.Equal(t, "MFA_SESSION_TOKEN", out.Cred.Section(profile).Key("aws_session_token").String())
	}
	assert.Equal(t, "ORIGIN_KEY_ID", out.Cred.Section("test-mfa_no_mfa").Key("aws_access_key_id").String())
}

func TestConfigRole(t *testing.T) {
	dir := useTempAWSFolder(t)

	executor([]string{"aws-login", "config", "role", "-p", "new-role", "-s", "test-mfa", "-n", "arn", "-r", "arn:dummy-role"})

	section := NewConfig(dir).Conf.Section("profile new-role")
	assert.Equal(t, "arn", section.Key("mfa_serial").String())
	assert.Equal(t, "43200", section.Key("duration").String())
	assert.Equal(t, "test-mfa", section.Key("c_source_profile").String())
	assert.Equal(t, "arn:dummy-role", section.Key("c_role_arn").String())
}

func TestRoleLogin(t *testing.T) {
	dir := useTempAWSFolder(t)
	expectRoleLogin(t, "", DefaultSessionName)

	executor([]string{"aws-login", "-p", "test-role", "-d"})

	out := NewConfig(dir)
	for _, profile := range []string{"test-role", "default"} {
		assert.Equal(t, "ROLE_KEY_ID", out.Cred.Section(profile).Key("aws_access_key_id").String())
		assert.Equal(t, "ROLE_SESSION_TOKEN", out.Cred.Section(profile).Key("aws_session_token").String())
	}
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

// useTempAWSFolder points the aws folder to a temp folder holding a plain profile, a mfa profile and a role profile
func useTempAWSFolder(t *testing.T) string {
	dir := t.TempDir()
	conf := `[profile test-plain]
region = us-east-1

[profile test-mfa]
mfa_serial = arn:mfa
duration = 43200

[profile test-role]
mfa_serial = arn:mfa
duration = 3600
c_source_profile = test-mfa
c_role_arn = arn:aws:iam::123456789012:role/dummy
`
	cred := `[test-plain]
aws_access_key_id = PLAIN_KEY_ID
aws_secret_access_key = PLAIN_SECRET

[test-mfa_no_mfa]
aws_access_key_id = ORIGIN_KEY_ID
aws_secret_access_key = ORIGIN_SECRET

[test-mfa]
aws_access_key_id = SESSION_KEY_ID
aws_secret_access_key = SESSION_SECRET
aws_session_token = SESSION_TOKEN
`
	assert.NoError(t, os.WriteFile(filepath.Join(dir, configFile_), []byte(conf), 0600))
	assert.NoError(t, os.WriteFile(filepath.Join(dir, credentialsFile_), []byte(cred), 0600))

	oldPath, oldIn, oldOut := awsFoldPath, stdin, stdout
	awsFoldPath = dir
	stdin = strings.NewReader("123456\n")
	t.Cleanup(func() {
		awsFoldPath, stdin, stdout = oldPath, oldIn, oldOut
	})
	return dir
}

func expectRoleLogin(t *testing.T, policy string, sessionName string, policyArns ...string) {
	ctrl := gomock.NewController(t)
	t.Cleanup(ctrl.Finish)
	m := NewMockAWS(ctrl)
	m.EXPECT().GetAssumeRoleSession(gomock.Any()).DoAndReturn(func(input *GetAssumeRoleRoleInput) (*SessionCredential, error) {
		assert.Equal(t, policy, input.Policy)
		assert.ElementsMatch(t, policyArns, input.PolicyArns)
		assert.Equal(t, sessionName, input.SessionName)
		assert.Equal(t, "123456", input.Code)
		return &SessionCredential{
			AccessKey:    "ROLE_KEY_ID",
			SecretKey:    "ROLE_SECRET",
			SessionToken: "ROLE_SESSION_TOKEN",
			Expiration:   time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC),
			AssumedRoleUser: &AssumedRoleUser{
				AssumedRoleId: "AROAEXAMPLE:" + sessionName,
				Arn:           "arn:aws:sts::123456789012:assumed-role/dummy/" + sessionName,
			},
		}, nil
	})
	aws = m
}

const testPolicy = `{
	"Version": "2012-10-17",
	"Statement": [{"Effect": "Allow", "Action": "s3:Get*", "Resource": "*"}]
}`

// assertSessionJSON checks the role session is printed as json and the credentials file is left as credBefore
func assertSessionJSON(t *testing.T, dir string, credBefore []byte, printed string, sessionName string) {
	assert.JSONEq(t, fmt.Sprintf(`{
		"Credentials": {
			"AccessKeyId": "ROLE_KEY_ID",
			"SecretAccessKey": "ROLE_SECRET",
			"SessionToken": "ROLE_SESSION_TOKEN",
			"Expiration": "2026-11-30T12:00:00Z"
		},
		"AssumedRoleUser": {
			"AssumedRoleId": "AROAEXAMPLE:%[1]s",
			"Arn": "arn:aws:sts::123456789012:assumed-role/dummy/%[1]s"
		}
	}`, sessionName), printed)
	credAfter, _ := os.ReadFile(filepath.Join(dir, credentialsFile_))
	assert.Equal(t, string(credBefore), string(credAfter))
}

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
	var prompt, printed strings.Builder
	stdout = &printed
	credBefore, _ := os.ReadFile(filepath.Join(dir, credentialsFile_))
	oldTTY := openTTY
	t.Cleanup(func() { openTTY = oldTTY })
	openTTY = func() (io.ReadWriteCloser, error) {
		return fakeTTY{strings.NewReader(""), &prompt}, nil
	}
	expectRoleLogin(t, testPolicyCompact, "audit")

	executor([]string{"aws-login", "-p", "test-role", "--policy", policyPath, "--name", "audit"})

	assert.Contains(t, prompt.String(), "MFA code: ")
	assertSessionJSON(t, dir, credBefore, printed.String(), "audit")
}

func TestRoleLoginPolicyEnvProfileNotice(t *testing.T) {
	dir := useTempAWSFolder(t)
	policyPath := filepath.Join(dir, "policy.json")
	assert.NoError(t, os.WriteFile(policyPath, []byte(testPolicy), 0600))
	t.Setenv("AWS_PROFILE", "test-role")
	var out strings.Builder
	stdout = io.Discard
	oldTTY := openTTY
	t.Cleanup(func() { openTTY = oldTTY })
	openTTY = func() (io.ReadWriteCloser, error) {
		return fakeTTY{strings.NewReader(""), &out}, nil
	}
	expectRoleLogin(t, testPolicyCompact, DefaultSessionName)

	executor([]string{"aws-login", "--policy", policyPath})

	assert.Contains(t, out.String(), "Using AWS_PROFILE environment: ")
	assert.Contains(t, out.String(), "MFA code: ")
}

type fakeTTY struct {
	io.Reader
	io.Writer
}

func (fakeTTY) Close() error { return nil }

func TestRoleLoginPolicyStdin(t *testing.T) {
	dir := useTempAWSFolder(t)
	stdin = strings.NewReader(testPolicy)
	var printed strings.Builder
	stdout = &printed
	credBefore, _ := os.ReadFile(filepath.Join(dir, credentialsFile_))
	oldTTY := openTTY
	t.Cleanup(func() { openTTY = oldTTY })
	openTTY = func() (io.ReadWriteCloser, error) {
		return fakeTTY{strings.NewReader("123456\n"), io.Discard}, nil
	}
	expectRoleLogin(t, testPolicyCompact, DefaultSessionName)

	executor([]string{"aws-login", "-p", "test-role", "--policy", "-"})

	assertSessionJSON(t, dir, credBefore, printed.String(), DefaultSessionName)
}

func TestRoleLoginPolicyArns(t *testing.T) {
	const readOnly = "arn:aws:iam::aws:policy/ReadOnlyAccess"
	const custom = "arn:aws:iam::123456789012:policy/team/my-policy"
	for name, args := range map[string][]string{
		"comma separated": {"--policy-arns", readOnly + "," + custom},
		"repeated":        {"--policy-arns", readOnly, "--policy-arns", custom},
	} {
		t.Run(name, func(t *testing.T) {
			dir := useTempAWSFolder(t)
			var prompt, printed strings.Builder
			stdout = &printed
			credBefore, _ := os.ReadFile(filepath.Join(dir, credentialsFile_))
			oldTTY := openTTY
			t.Cleanup(func() { openTTY = oldTTY })
			openTTY = func() (io.ReadWriteCloser, error) {
				return fakeTTY{strings.NewReader(""), &prompt}, nil
			}
			expectRoleLogin(t, "", DefaultSessionName, readOnly, custom)

			executor(append([]string{"aws-login", "-p", "test-role"}, args...))

			assert.Contains(t, prompt.String(), "MFA code: ")
			assertSessionJSON(t, dir, credBefore, printed.String(), DefaultSessionName)
		})
	}
}

func TestParsePolicyArns(t *testing.T) {
	arns, err := parsePolicyArns([]string{" arn:aws:iam::aws:policy/ReadOnlyAccess ", "arn:aws-cn:iam::123456789012:policy/a"})
	assert.NoError(t, err)
	assert.Equal(t, []string{"arn:aws:iam::aws:policy/ReadOnlyAccess", "arn:aws-cn:iam::123456789012:policy/a"}, arns)

	for _, bad := range []string{"", "ReadOnlyAccess", "arn:aws:iam::123456789012:role/admin", "arn:aws:s3:::bucket"} {
		_, err = parsePolicyArns([]string{bad})
		assert.Error(t, err, bad)
	}

	tooMany := make([]string, MaxPolicyArns+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("arn:aws:iam::123456789012:policy/p%d", i)
	}
	_, err = parsePolicyArns(tooMany)
	assert.ErrorContains(t, err, "at most 10")
}

func TestCompletionArgs(t *testing.T) {
	const flag = "--generate-bash-completion"
	tests := []struct {
		name string
		args []string
		want []string
	}{
		{"bare double dash", []string{"aws-login", "--", flag}, []string{"aws-login", flag}},
		{"double dash in sub-command", []string{"aws-login", "config", "mfa", "--", flag}, []string{"aws-login", "config", "mfa", flag}},
		{"single dash", []string{"aws-login", "-", flag}, []string{"aws-login", "-", flag}},
		{"no partial flag", []string{"aws-login", flag}, []string{"aws-login", flag}},
		{"double dash without completion", []string{"aws-login", "--"}, []string{"aws-login", "--"}},
		{"earlier double dash", []string{"aws-login", "--", "x", flag}, []string{"aws-login", "--", "x", flag}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, completionArgs(tt.args))
		})
	}
}
