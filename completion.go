package main

import (
	"fmt"
	"os"
	"strings"

	mapset "github.com/deckarep/golang-set"
	"github.com/urfave/cli/v2"
)

const (
	TextGenerateConfig = "generate new config item"
	TextProfile        = "login use profile"
	TextShowHelp       = "display help document"
	TextShowVersion    = "show version"
	TextSetToDefault   = "set current profile to default"
	TextPolicy         = "session policy json for role profile, a file path or - for stdin, prints the session as json"
	TextPolicyArns     = "managed policy arns as session policies for role profile, comma separated, prints the session as json"
	TextSessionName    = "role session name for role profile"

	TextConfigMFA  = "generate config using mfa"
	TextConfigRole = "generate config for role using mfa"

	TextConfMFAProfile = "the profile name use to login with mfa, notice it will move profile to <name>_no_mfa and generate a new profile using mfa"

	TextSerialNumber = "mfa serial number for your account"
	TextDuration     = "session duration in seconds, default is 12 hours, notice if you use mfa from a session, the duration will be 1 hour max"
	TextRoleArn      = "arn of the role to assume"

	TextConfRoleSourceProfile = "origin profile name to perform assume role"
	TextConfRoleProfile       = "new profile name using role"
)

// getLastArgument get last not --generate-bash-completion argument for n's level sub-command
func getLastArgument(level int) string {
	args := os.Args[1+level:]
	l := len(args)
	if l == 0 {
		return ""
	}
	if l == 1 {
		if args[0] == "--generate-bash-completion" {
			return ""
		} else {
			return args[0]
		}
	}
	if args[l-1] == "--generate-bash-completion" {
		return args[l-2]
	}
	return args[l-1]
}

// completionArgs drops a bare "--" typed right before the completion flag,
// since urfave/cli disables completion when the arguments contain "--".
func completionArgs(args []string) []string {
	l := len(args)
	if l < 2 || args[l-1] != "--generate-bash-completion" || args[l-2] != "--" {
		return args
	}
	out := make([]string, 0, l-1)
	out = append(out, args[:l-2]...)
	return append(out, args[l-1])
}

// printWithExplain makes input into value explain pair.
// It will print following prompt results when completion:
//
//     some result     | explanation for "some result"
//
func printWithExplain(v string, e string) {
	escapedV := strings.Replace(v, ":", "\\:", -1)
	escapedV = strings.Replace(escapedV, " ", "\\ ", -1)
	if e == "" {
		fmt.Println(escapedV)
	} else {
		fmt.Printf("%s:%s\n", escapedV, e)
	}
}

// loginBashComplete, bash complete for `aws-login`
func loginBashComplete(c *cli.Context) {
	last := getLastArgument(0)
	if last == "" {
		printWithExplain("config", TextGenerateConfig)
		printWithExplain("--profile", TextProfile)
		printWithExplain("--policy", TextPolicy)
		printWithExplain("--policy-arns", TextPolicyArns)
		printWithExplain("--name", TextSessionName)
		printWithExplain("--help", TextShowHelp)
		printWithExplain("--version", TextShowVersion)
		return
	}

	if last == "-p" || last == "--profile" {
		for k, v := range NewConfig(awsFoldPath).listMFAProfiles() {
			printWithExplain(k, v)
		}
		return
	}

	if last == "--policy" || last == "--policy-arns" || last == "--name" {
		return
	}

	flagSet := mapset.NewSet()
	for _, f := range c.FlagNames() {
		flagSet.Add(f)
	}
	if !flagSet.Contains("profile") {
		if last == "-" {
			printWithExplain("p", TextProfile)
		} else if last == "--" {
			printWithExplain("profile", TextProfile)
		} else {
			printWithExplain("-p", TextProfile)
		}
	}
	if !flagSet.Contains("default") {
		if last == "-" {
			printWithExplain("d", TextSetToDefault)
		} else if last == "--" {
			printWithExplain("default", TextSetToDefault)
		} else {
			printWithExplain("-d", TextSetToDefault)
		}
	}
	// --policy and --policy-arns are mutually exclusive
	if !flagSet.Contains(Policy) && !flagSet.Contains(PolicyArns) {
		if last == "--" {
			printWithExplain(Policy, TextPolicy)
			printWithExplain(PolicyArns, TextPolicyArns)
		} else if last != "-" {
			printWithExplain("--policy", TextPolicy)
			printWithExplain("--policy-arns", TextPolicyArns)
		}
	}
	if !flagSet.Contains(SessionName) {
		if last == "--" {
			printWithExplain(SessionName, TextSessionName)
		} else if last != "-" {
			printWithExplain("--name", TextSessionName)
		}
	}
}

// configBashComplete, bash complete for `aws-login config`
func configBashComplete(_ *cli.Context) {
	printWithExplain(MFA, TextConfigMFA)
	printWithExplain(Role, TextConfigRole)
}

// configMFABashComplete, bash complete for `aws-login config mfa`
func configMFABashComplete(c *cli.Context) {
	last := getLastArgument(2)
	if last == "-p" || last == "--profile" {
		for p := range NewConfig(awsFoldPath).listPossibleProfiles().Iter() {
			printWithExplain(p.(string), "")
		}
		return
	}

	flagSet := mapset.NewSet()
	for _, f := range c.FlagNames() {
		flagSet.Add(f)
	}

	// if current position is serial number and profile is given
	// try to return mfa string by fetch information for aws
	if last == "-n" || last == fmt.Sprintf("--%s", SerialNumber) {
		if flagSet.Contains("profile") {
			p := c.String("profile")
			// todo: possible session timeout if config same profile name twice
			printWithExplain(aws.GetMFAString(p), "mfa string or prefix for given profile")
		}
		return
	}

	if !flagSet.Contains("profile") {
		if last == "-" {
			printWithExplain("p", TextConfMFAProfile)
		} else if last == "--" {
			printWithExplain("profile", TextConfMFAProfile)
		} else {
			printWithExplain("-p", TextConfMFAProfile)
		}
	}
	if !flagSet.Contains(SerialNumber) {
		if last == "-" {
			printWithExplain("n", TextSerialNumber)
		} else if last == "--" {
			printWithExplain(SerialNumber, TextSerialNumber)
		} else {
			printWithExplain("-n", TextSerialNumber)
		}
	}
	if !flagSet.Contains(Duration) {
		if last == "-" {
			printWithExplain("t", TextDuration)
		} else if last == "--" {
			printWithExplain(Duration, TextDuration)
		} else {
			printWithExplain("-t", TextDuration)
		}
	}
}

func configRoleBashComplete(c *cli.Context) {
	last := getLastArgument(2)
	if last == "-s" || last == "--source-profile" {
		for p := range NewConfig(awsFoldPath).listPossibleProfiles().Iter() {
			fmt.Println(strings.ReplaceAll(p.(string), " ", "\\ "))
		}
		return
	}

	flagSet := mapset.NewSet()
	for _, f := range c.FlagNames() {
		flagSet.Add(f)
	}

	if last == "-n" || last == fmt.Sprintf("--%s", SerialNumber) {
		if flagSet.Contains(SourceProfile) {
			p := c.String(SourceProfile)
			// todo: possible session timeout if config same profile name twice
			printWithExplain(aws.GetMFAString(p), "mfa string or prefix for given profile")
		}
		return
	}

	if last == "-r" || last == fmt.Sprintf("--%s", RoleArn) {
		return
	}

	if !flagSet.Contains(SourceProfile) {
		if last == "-" {
			printWithExplain("s", TextConfRoleSourceProfile)
		} else if last == "--" {
			printWithExplain(SourceProfile, TextConfRoleSourceProfile)
		} else {
			printWithExplain("-s", TextConfRoleSourceProfile)
		}
	}

	if !flagSet.Contains(Profile) {
		if last == "-" {
			printWithExplain("p", TextConfRoleProfile)
		} else if last == "--" {
			printWithExplain("profile", TextConfRoleProfile)
		} else {
			printWithExplain("-p", TextConfRoleProfile)
		}
	}

	if !flagSet.Contains(RoleArn) {
		if last == "-" {
			printWithExplain("r", TextRoleArn)
		} else if last == "--" {
			printWithExplain(RoleArn, TextRoleArn)
		} else {
			printWithExplain("-r", TextRoleArn)
		}
	}

	if !flagSet.Contains(SerialNumber) {
		if last == "-" {
			printWithExplain("n", TextSerialNumber)
		} else if last == "--" {
			printWithExplain(SerialNumber, TextSerialNumber)
		} else {
			printWithExplain("-n", TextSerialNumber)
		}
	}
	if !flagSet.Contains(Duration) {
		if last == "-" {
			printWithExplain("t", TextDuration)
		} else if last == "--" {
			printWithExplain(Duration, TextDuration)
		} else {
			printWithExplain("-t", TextDuration)
		}
	}

}
