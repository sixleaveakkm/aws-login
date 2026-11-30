package main

import (
	"fmt"
	"io"
	"log"
	"os"
	"regexp"

	"github.com/urfave/cli/v2"
	"gopkg.in/ini.v1"
)

const Version = "0.7"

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
	JSON               = "json"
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
			&cli.BoolFlag{
				Name:  JSON,
				Usage: "print the session as json (same shape as 'aws sts assume-role') to stdout instead of writing to the credentials file",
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
	err := app.Run(args)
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

// messageOut is where prompts and notices go.
// With --json, stdout carries only the json, so they go to stderr.
func messageOut(c *cli.Context) io.Writer {
	if c.Bool(JSON) {
		return os.Stderr
	}
	return stdout
}

// login process the input, and handler to mfa's or role's login function
// the input profile is checked previously
func loginAction(c *cli.Context) error {
	setToDefault := c.Bool("default")
	asJSON := c.Bool(JSON)
	if asJSON && setToDefault {
		return fmt.Errorf("--%s writes nothing to aws files, it cannot be used with --default", JSON)
	}

	if c.Args().Present() {
		return fmt.Errorf("unexpected argument %q, the mfa code is entered at the prompt", c.Args().First())
	}

	profile := getProfile(c)
	code, err := promptSixDigitCode(messageOut(c))
	if err != nil {
		return err
	}

	config := NewConfig(awsFoldPath)
	confSection, err := config.Conf.GetSection(Profile + " " + profile)
	if err != nil {
		scriptName := os.Args[0]
		return fmt.Errorf("%q %w\nYou could try:\n\t%s config <mfa|role> ...\n to create config", profile, NoProfileError, scriptName)
	}
	var confData ConfigData
	_ = confSection.MapTo(&confData)

	if confData.SourceProfile != "" {
		return loginForRole(config, profile, code, setToDefault, asJSON)
	} else {
		return loginForMFA(config, profile, code, setToDefault, asJSON)
	}
}
