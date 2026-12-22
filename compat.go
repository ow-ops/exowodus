package main

import (
	"errors"
	"os"

	"github.com/spf13/pflag"
)

func configEnv(name string) string {
	if value, ok := os.LookupEnv("EXOWODUS_" + name); ok {
		return value
	}
	return os.Getenv("EXODUS_" + name)
}

// envVar adds a flag set from the environment. Cobra must not print the value
// as the flag's default.
func envVar(fs *pflag.FlagSet, p *string, flag, env, usage string) {
	fs.StringVar(p, flag, configEnv(env), usage)
	fs.Lookup(flag).DefValue = ""
}

func defaultArchiveDir() string {
	if _, err := os.Stat("exowodus-archive"); errors.Is(err, os.ErrNotExist) {
		if _, err := os.Stat("exodus-archive/manifest.json"); err == nil {
			return "exodus-archive"
		}
	}
	return "exowodus-archive"
}
