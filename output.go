package main

import (
	"encoding/json"
	"io"
	"os"
	"time"
)

var stdout io.Writer = os.Stdout

type sessionJSON struct {
	Credentials     credentialsJSON
	AssumedRoleUser *AssumedRoleUser `json:",omitempty"`
}

type credentialsJSON struct {
	AccessKeyId     string
	SecretAccessKey string
	SessionToken    string
	Expiration      time.Time
}

// printSessionJSON writes the session in the shape of `aws sts assume-role` output.
// AssumedRoleUser is absent for a mfa session, as in `aws sts get-session-token`.
func printSessionJSON(w io.Writer, cred *SessionCredential) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "    ")
	return enc.Encode(sessionJSON{
		Credentials: credentialsJSON{
			AccessKeyId:     cred.AccessKey,
			SecretAccessKey: cred.SecretKey,
			SessionToken:    cred.SessionToken,
			Expiration:      cred.Expiration.UTC(),
		},
		AssumedRoleUser: cred.AssumedRoleUser,
	})
}
