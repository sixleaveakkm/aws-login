package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"regexp"
	"strings"

	"github.com/urfave/cli/v2"
	"gopkg.in/ini.v1"
)

const Version = "0.8"

const (
	Duration           = "duration"
	Profile            = "profile"
	SerialNumber       = "serial-number"
	SerialNumberInFile = "mfa_serial"
	MFA                = "mfa"
	Role               = "role"
	SourceProfile      = "source-profile"
	RoleArn            = "role-arn"
	NoMFA              = "no-mfa"
	Policy             = "policy"
	PolicyArns         = "policy-arns"
	SessionName        = "name"
	// PolicyFromStdin is the --policy value to read the policy from stdin
	PolicyFromStdin = "-"
	// MaxPolicyArns is the sts limit of managed session policies
	MaxPolicyArns = 10
	// DefaultDurationSeconds 12 hours
	DefaultDurationSeconds = 43200
)

var (
	aws AWS
)

func init() {
	ini.PrettyEqual = true
	ini.PrettyFormat = false

	aws = AWSImpl{}
	setAWSFolderDefault()
}

func main() {
	executor(os.Args)
}

func executor(args []string) {
	app := &cli.App{
		Name:                 "aws-login",
		Usage:                "login your aws cli",
		Version:              Version,
		EnableBashCompletion: true,
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:    "profile",
				Aliases: []string{"p"},
				Usage:   "mfa or role profile name to login, if AWS_PROFILE env found without `_no_mfa` suffix, use it as value, else set default is \"default\"",
				Value:   "",
			},
			&cli.BoolFlag{
				Name:    "default",
				Aliases: []string{"d"},
				Usage:   "profile set as default",
				Value:   false,
			},
			&cli.StringFlag{
				Name:  Policy,
				Usage: "session policy json to restrict the assumed role session, a file path or \"-\" to read from stdin. The session is printed as json (same shape as 'aws sts assume-role') to stdout instead of writing to the credentials file (role profile only)",
			},
			&cli.StringSliceFlag{
				Name:  PolicyArns,
				Usage: "managed policy arns used as session policies to restrict the assumed role session, comma separated or given multiple times, up to 10. The session is printed as json like --policy, and it cannot be used with --policy (role profile only)",
			},
			&cli.StringFlag{
				Name:  SessionName,
				Usage: "role session name (role profile only)",
				Value: DefaultSessionName,
			},
		},
		Action:       loginAction,
		BashComplete: loginBashComplete,
		Commands: []*cli.Command{
			{
				Name:  "config",
				Usage: "config MFA or role method",
				Subcommands: []*cli.Command{
					MFACommand,
					RoleCommand,
				},
				Action:       configAction,
				BashComplete: configBashComplete,
			},
		},
	}
	err := app.Run(completionArgs(args))
	if err != nil {
		log.Fatal(err)
	}
}

// configAction for `aws-login config` which only contains two sub-commands
func configAction(c *cli.Context) error {
	return cli.ShowAppHelp(c)
}

// isSixDigit checks given string is a syntax valid mfa code
func isSixDigit(code string) bool {
	reg := regexp.MustCompile(`^\d{6}$`)
	return reg.MatchString(code)
}

// openTTY opens the terminal to prompt on, so the prompt stays visible however the output is redirected.
var openTTY = func() (io.ReadWriteCloser, error) {
	return os.OpenFile("/dev/tty", os.O_RDWR, 0)
}

// loadPolicy reads the session policy from a file path, or from stdin when from is PolicyFromStdin.
// It returns the policy as compact json, since whitespace counts against the sts size limit.
func loadPolicy(from string) (string, error) {
	var raw []byte
	var err error
	if from == PolicyFromStdin {
		raw, err = io.ReadAll(stdin)
	} else {
		raw, err = os.ReadFile(from)
	}
	if err != nil {
		return "", fmt.Errorf("failed to read policy, %w", err)
	}
	var buf bytes.Buffer
	if err = json.Compact(&buf, raw); err != nil {
		return "", fmt.Errorf("policy is not valid json, %w", err)
	}
	return buf.String(), nil
}

var policyArnPattern = regexp.MustCompile(`^arn:[a-z0-9-]+:iam::(\d{12}|aws):policy/.+$`)

// parsePolicyArns checks the --policy-arns values are iam policy arns within the sts limit.
func parsePolicyArns(values []string) ([]string, error) {
	arns := make([]string, 0, len(values))
	for _, v := range values {
		arn := strings.TrimSpace(v)
		if !policyArnPattern.MatchString(arn) {
			return nil, fmt.Errorf("%q is not a managed policy arn, expect arn:aws:iam::<account-id|aws>:policy/<name>", arn)
		}
		arns = append(arns, arn)
	}
	if len(arns) > MaxPolicyArns {
		return nil, fmt.Errorf("--%s takes at most %d arns, got %d", PolicyArns, MaxPolicyArns, len(arns))
	}
	return arns, nil
}

// login process the input, and handler to mfa's or role's login function
// the input profile is checked previously
func loginAction(c *cli.Context) error {
	if c.Args().Present() {
		return fmt.Errorf("unexpected argument %q, the mfa code is entered at the prompt", c.Args().First())
	}

	setToDefault := c.Bool("default")
	if c.IsSet(Policy) && c.IsSet(PolicyArns) {
		return fmt.Errorf("--%s and --%s cannot be used together", Policy, PolicyArns)
	}
	restricted := c.IsSet(Policy) || c.IsSet(PolicyArns)
	if restricted && setToDefault {
		return fmt.Errorf("--%s and --%s write nothing to aws files, they cannot be used with --default", Policy, PolicyArns)
	}

	// With a session policy, stdout carries only the json, so prompts and notices go to the terminal.
	out := io.Writer(os.Stdout)
	var tty io.ReadWriteCloser
	var ttyErr error
	if restricted {
		out = os.Stderr
		if tty, ttyErr = openTTY(); ttyErr == nil {
			defer tty.Close()
			out = tty
		}
	}

	profile := getProfile(c, out)

	config := NewConfig(awsFoldPath)
	confSection, err := config.Conf.GetSection(Profile + " " + profile)
	if err != nil {
		scriptName := os.Args[0]
		return fmt.Errorf("%q %w\nYou could try:\n\t%s config <mfa|role> ...\n to create config", profile, NoProfileError, scriptName)
	}
	var confData ConfigData
	_ = confSection.MapTo(&confData)

	isRole := confData.SourceProfile != ""
	if !isRole && (restricted || c.IsSet(SessionName)) {
		return fmt.Errorf("--%s, --%s and --%s only apply to a role profile, %q is a mfa profile", Policy, PolicyArns, SessionName, profile)
	}

	session := roleSessionOptions{Name: c.String(SessionName)}
	if c.IsSet(PolicyArns) {
		if session.PolicyArns, err = parsePolicyArns(c.StringSlice(PolicyArns)); err != nil {
			return err
		}
	}
	codeIn := stdin
	if c.IsSet(Policy) {
		if session.Policy, err = loadPolicy(c.String(Policy)); err != nil {
			return err
		}
		if c.String(Policy) == PolicyFromStdin {
			if ttyErr != nil {
				return fmt.Errorf("stdin carries the policy and no terminal is available to enter the mfa code, %w", ttyErr)
			}
			codeIn = tty
		}
	}

	code, err := promptSixDigitCode(codeIn, out)
	if err != nil {
		return err
	}

	if isRole {
		return loginForRole(config, profile, code, setToDefault, session)
	} else {
		return loginForMFA(config, profile, code, setToDefault)
	}
}
