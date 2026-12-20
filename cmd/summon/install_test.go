package main

import (
	"encoding/xml"
	"io"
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
