package main

import (
	"encoding/xml"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSystemdUnitQuotesArguments(t *testing.T) {
	unit := systemdUnit("/opt/my tools/summon", []string{"--state-dir", "/data/50%/s", `--hostname=a"b$c\d`})
	want := `ExecStart="/opt/my tools/summon" up "--state-dir" "/data/50%%/s" "--hostname=a\"b$$c\\d"` + "\n"
	if !strings.Contains(unit, want) {
		t.Errorf("unit lacks %q:\n%s", want, unit)
	}
}

func TestLaunchdPlistIsValidXML(t *testing.T) {
	plist := launchdPlist("/opt/summon", []string{"--hostname=a<b&c"}, "/logs/a&b/summon.log")
	var texts []string
	dec := xml.NewDecoder(strings.NewReader(plist))
	dec.Strict = true
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("plist isn't valid XML: %v\n%s", err, plist)
		}
		if c, ok := tok.(xml.CharData); ok && strings.TrimSpace(string(c)) != "" {
			texts = append(texts, string(c))
		}
	}
	got := strings.Join(texts, "|")
	if strings.Contains(plist, "PATH") {
		t.Error("the service must not carry a PATH")
	}
	for _, want := range []string{"/opt/summon|up|--hostname=a<b&c", "StandardErrorPath|/logs/a&b/summon.log"} {
		if !strings.Contains(got, want) {
			t.Errorf("plist lacks %q in %q", want, got)
		}
	}
}

func TestSocketFromEndpoint(t *testing.T) {
	for endpoint, want := range map[string]string{
		"unix:///run/user/1000/rex/server.sock":                         "/run/user/1000/rex/server.sock",
		"unix:///Users/a/Library/Application%20Support/rex/server.sock": "/Users/a/Library/Application Support/rex/server.sock",
		"unix:///tmp/100%/rex.sock":                                     "/tmp/100%/rex.sock",
		"https://host.example.com":                                      "",
		"":                                                              "",
	} {
		if got := socketFromEndpoint(endpoint); got != want {
			t.Errorf("socketFromEndpoint(%q) = %q, want %q", endpoint, got, want)
		}
	}
}

func TestStableExecutable(t *testing.T) {
	yes := func(string) bool { return true }
	no := func(string) bool { return false }
	for _, tt := range []struct {
		exe    string
		exists func(string) bool
		want   string
	}{
		{"/opt/homebrew/Cellar/summon/0.1.0/bin/summon", yes, "/opt/homebrew/opt/summon/bin/summon"},
		{"/home/linuxbrew/.linuxbrew/Cellar/summon/1.2.3/bin/summon", yes, "/home/linuxbrew/.linuxbrew/opt/summon/bin/summon"},
		{"/opt/homebrew/Cellar/summon/0.1.0/bin/summon", no, "/opt/homebrew/Cellar/summon/0.1.0/bin/summon"},
		{"/home/a/.local/bin/summon", yes, "/home/a/.local/bin/summon"},
		{"/data/Cellar/notes/summon", yes, "/data/Cellar/notes/summon"},
	} {
		if got := stableExecutable(tt.exe, tt.exists); got != tt.want {
			t.Errorf("stableExecutable(%q) = %q, want %q", tt.exe, got, tt.want)
		}
	}
}

func TestRotateFD(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "summon.log")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fd := int(f.Fd())

	f.WriteString("old line\n")
	if rotateFD(fd, path, 100) {
		t.Fatal("rotated a file under the limit")
	}
	f.WriteString(strings.Repeat("x", 200) + "\n")
	if !rotateFD(fd, path, 100) {
		t.Fatal("didn't rotate a file over the limit")
	}
	f.WriteString("new line\n") // same descriptor, as a crash report would use

	old, _ := os.ReadFile(path + ".1")
	cur, _ := os.ReadFile(path)
	if !strings.HasPrefix(string(old), "old line\n") || string(cur) != "new line\n" {
		t.Errorf("after rotation: .1 starts %q, current is %q", string(old)[:min(len(old), 20)], cur)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("new log mode = %v", fi.Mode().Perm())
	}

	// A descriptor on some other file, or on something that isn't a file,
	// is left alone.
	other, _ := os.CreateTemp(dir, "other")
	defer other.Close()
	other.WriteString(strings.Repeat("y", 500))
	if rotateFD(int(other.Fd()), path, 100) {
		t.Error("rotated a descriptor that isn't the log file")
	}
	r, w, _ := os.Pipe()
	defer r.Close()
	defer w.Close()
	if rotateFD(int(w.Fd()), path, 0) {
		t.Error("rotated a pipe")
	}
}

func TestVersionLines(t *testing.T) {
	for _, tt := range []struct{ daemon, command, want string }{
		{"0.1.1", "0.1.1", "Version:  0.1.1\n"},
		{"0.1.0", "0.1.1", "run \"summon install\""},
		{"", "0.1.1", "older than 0.1.0"},
	} {
		if got := versionLines(tt.daemon, tt.command); !strings.Contains(got, tt.want) {
			t.Errorf("versionLines(%q, %q) = %q, want it to contain %q", tt.daemon, tt.command, got, tt.want)
		}
	}
	if got := versionLines("0.1.1", "0.1.1"); strings.Contains(got, "install") {
		t.Errorf("matching versions suggest a restart: %q", got)
	}
}
