package main

import (
	"flag"
	"fmt"
	"runtime"
	"runtime/debug"
)

// Set at build time with -ldflags "-X main.version=...". A build without them,
// such as "go build" in a checkout, reports what the Go toolchain recorded.
var (
	version = ""
	commit  = ""
	date    = ""
)

// buildVersion returns the version, commit and build date of this binary.
func buildVersion() (v, c, d string) {
	v, c, d = version, commit, date
	if info, ok := debug.ReadBuildInfo(); ok {
		dirty := false
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				if c == "" {
					c = s.Value
				}
			case "vcs.time":
				if d == "" {
					d = s.Value
				}
			case "vcs.modified":
				dirty = s.Value == "true"
			}
		}
		if version == "" && dirty && c != "" {
			c += " (modified)"
		}
	}
	if v == "" {
		v = "dev"
	}
	return v, c, d
}

// shortVersion is the version as one word, for status output.
func shortVersion() string {
	v, c, _ := buildVersion()
	if v == "dev" && len(c) >= 7 {
		return "dev-" + c[:7]
	}
	return v
}

func cmdVersion(*flag.FlagSet) error {
	v, c, d := buildVersion()
	fmt.Printf("summon %s\n", v)
	if c != "" {
		fmt.Printf("commit: %s\n", c)
	}
	if d != "" {
		fmt.Printf("built: %s\n", d)
	}
	fmt.Printf("go: %s %s/%s\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
	return nil
}
