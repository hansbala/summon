package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

type command struct {
	name  string
	group string
	short string // one line, shown in the command list
	long  string // shown at the top of the command's own help
	args  string // after "summon NAME" in the usage line
	flags func() *flag.FlagSet
	run   func(fs *flag.FlagSet) error
}

var groups = []string{"Setup", "Daemon", "Other"}

func findCommand(name string) *command {
	for i := range commands {
		if commands[i].name == name {
			return &commands[i]
		}
	}
	return nil
}

// heading returns s in bold when w is a terminal.
func heading(w *os.File, s string) string {
	fi, err := w.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 || os.Getenv("NO_COLOR") != "" {
		return s
	}
	return "\x1b[1m" + s + "\x1b[0m"
}

func printHelp(w *os.File) {
	fmt.Fprint(w, "Your machines' Rex servers, connected over your own Tailscale mesh.\n\n")
	fmt.Fprintf(w, "%s\n  summon [command] [flags]\n", heading(w, "Usage:"))
	width := 0
	for _, c := range commands {
		width = max(width, len(c.name))
	}
	for _, g := range groups {
		fmt.Fprintf(w, "\n%s\n", heading(w, g+":"))
		for _, c := range commands {
			if c.group == g {
				fmt.Fprintf(w, "  %-*s  %s\n", width, c.name, c.short)
			}
		}
	}
	fmt.Fprintf(w, "\n%s\n  -h, --help  help for summon\n  --version   print version information\n", heading(w, "Options:"))
	fmt.Fprint(w, "\nRun \"summon COMMAND --help\" for more about a command.\n")
}

func printCommandHelp(w *os.File, c *command) {
	fmt.Fprintf(w, "%s\n\n", c.long)
	usage := "summon " + c.name
	if c.args != "" {
		usage += " " + c.args
	}
	fmt.Fprintf(w, "%s\n  %s\n\n%s\n", heading(w, "Usage:"), usage, heading(w, "Options:"))

	type row struct{ left, right string }
	var rows []row
	if c.flags != nil {
		c.flags().VisitAll(func(f *flag.Flag) {
			value, text := flag.UnquoteUsage(f)
			left := "--" + f.Name
			if len(f.Name) == 1 {
				left = "-" + f.Name
			}
			if value != "" {
				left += " " + value
			}
			if f.DefValue != "" && f.DefValue != "false" && f.DefValue != "0" {
				text += fmt.Sprintf(" (default %s)", f.DefValue)
			}
			rows = append(rows, row{left, text})
		})
	}
	rows = append(rows, row{"-h, --help", "help for " + c.name})
	width := 0
	for _, r := range rows {
		width = max(width, len(r.left))
	}
	for _, r := range rows {
		fmt.Fprintf(w, "  %-*s  %s\n", width, r.left, r.right)
	}
}

func fail(hint string, err error) {
	fmt.Fprintf(os.Stderr, "Error: %v\n", err)
	if hint != "" {
		fmt.Fprintf(os.Stderr, "\nRun \"%s\" for more information.\n", hint)
	}
}

// dispatch runs the command line and returns the exit status.
func dispatch(args []string) int {
	if len(args) == 0 {
		printHelp(os.Stdout)
		return 0
	}
	name, rest := args[0], args[1:]
	switch name {
	case "-h", "--help":
		printHelp(os.Stdout)
		return 0
	case "--version":
		name = "version"
	case "help":
		if len(rest) == 0 {
			printHelp(os.Stdout)
			return 0
		}
		name, rest = rest[0], []string{"--help"}
	}
	c := findCommand(name)
	if c == nil {
		what := "command"
		if strings.HasPrefix(name, "-") {
			what = "flag"
		}
		fail("summon --help", fmt.Errorf("unknown %s: %s", what, name))
		return 2
	}
	fs := flag.NewFlagSet(c.name, flag.ContinueOnError)
	if c.flags != nil {
		fs = c.flags()
	}
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	err := fs.Parse(rest)
	if name, ok := strings.CutPrefix(fmt.Sprint(err), "flag provided but not defined: -"); ok {
		err = fmt.Errorf("unknown flag: --%s", strings.TrimPrefix(name, "-"))
	}
	if err == nil && fs.NArg() > 0 {
		err = fmt.Errorf("unexpected argument: %s", fs.Arg(0))
	}
	switch {
	case errors.Is(err, flag.ErrHelp):
		printCommandHelp(os.Stdout, c)
		return 0
	case err != nil:
		fail("summon "+c.name+" --help", err)
		return 2
	}
	if err := c.run(fs); err != nil {
		fail("", err)
		return 1
	}
	return 0
}
