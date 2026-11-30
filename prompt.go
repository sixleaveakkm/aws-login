package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	a "github.com/logrusorgru/aurora"
)

var stdin io.Reader = os.Stdin

// promptSixDigitCode, prompt user on w to enter six digit code on r and return the code with enter
// If input if incorrect, prompt to re-enter
func promptSixDigitCode(r io.Reader, w io.Writer) (string, error) {
	reader := bufio.NewReader(r)
	fmt.Fprint(w, a.Bold(a.BrightCyan("MFA code: ")))

	for {
		text, err := reader.ReadString('\n')
		text = strings.TrimSpace(text)
		if isSixDigit(text) {
			return text, nil
		}
		if err != nil {
			return "", fmt.Errorf("no mfa code entered: %w", err)
		}

		fmt.Fprintf(w, "%s, %s",
			a.Bold(a.BrightRed("x Invalid Input")),
			a.Bold(a.BrightCyan("MFA code: ")),
		)
	}
}
