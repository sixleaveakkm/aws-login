package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	a "github.com/logrusorgru/aurora"
	"github.com/urfave/cli/v2"
)

// getProfile resolves the profile to use, the notice about AWS_PROFILE is written to w
func getProfile(c *cli.Context, w io.Writer) string {
	profile := c.String(Profile)
	if profile == "" {
		if envProfile := os.Getenv("AWS_PROFILE"); envProfile != "" && !strings.HasSuffix(envProfile, "_no_mfa") {
			profile = envProfile
			fmt.Fprint(w, "Using AWS_PROFILE environment: ", a.Bold(a.Blue(fmt.Sprintf("%s\n", envProfile))))
		} else {
			profile = "default"
		}
	}
	return profile
}
