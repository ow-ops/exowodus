package main

import (
	"strings"
	"testing"

	"github.com/spf13/pflag"
)

func TestHelpHidesEnvironmentValues(t *testing.T) {
	const secret = "env-secret-value"
	for _, name := range []string{
		"FROM_TOKEN", "FROM_PASSWORD", "FROM_ADMIN_TOKEN", "FROM_MAS_TOKEN", "FROM_MAS_CLIENT_ID", "FROM_MAS_CLIENT_SECRET",
		"MAS_DB", "SYNAPSE_DB", "TO_TOKEN", "TO_PASSWORD", "REGISTRATION_TOKEN", "TO_ADMIN_TOKEN",
		"SYNAPSE_PASSWORD_PEPPER", "SYNAPSE_MACAROON_SECRET",
	} {
		t.Setenv("EXOWODUS_"+name, secret)
	}
	read := 0
	for _, cmd := range newRootCmd().Commands() {
		if strings.Contains(cmd.UsageString(), secret) {
			t.Errorf("%s --help prints a value from the environment", cmd.Name())
		}
		cmd.Flags().VisitAll(func(f *pflag.Flag) {
			if f.Value.String() == secret {
				read++
			}
		})
	}
	if read == 0 {
		t.Fatal("no flag was read from the environment")
	}
}
