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

	oldPath, oldDebugging, oldIn, oldOut := awsFoldPath, debugging, stdin, stdout
	awsFoldPath, debugging = dir, false
	stdin = strings.NewReader("123456\n")
	t.Cleanup(func() {
		awsFoldPath, debugging, stdin, stdout = oldPath, oldDebugging, oldIn, oldOut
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
