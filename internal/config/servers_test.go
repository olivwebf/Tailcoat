package config

import (
	"fmt"
	"strings"
	"testing"
)

func TestServers(t *testing.T) {
	cfg, err := Parse([]byte("[[servers]]\nlabel = \"nas\"\nurl = \"https://nas.example-name.ts.net:7443\"\n\n[[servers]]\nlabel = \"Media box\"\nurl = \"https://media.example-name.ts.net\"\n"))
	if err != nil || len(cfg.Servers) != 2 || cfg.Servers[0].Label != "nas" || cfg.Servers[1].URL != "https://media.example-name.ts.net" {
		t.Fatalf("parsed %+v: %v", cfg.Servers, err)
	}
	if len(Default().Servers) != 0 {
		t.Error("a fresh install links to other servers")
	}
}

func TestServerURLRules(t *testing.T) {
	for _, good := range []string{
		"https://nas.example-name.ts.net",
		"https://nas.example-name.ts.net:7443",
		"https://nas.example-name.ts.net:443",
		"https://nas.example-name.ts.net:65535",
		"https://a.b.ts.net:1",
		"https://nas-2.tail1234.ts.net:7443",
	} {
		if err := checkServerURL(good); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
	for _, bad := range []string{
		"",
		"nas.example-name.ts.net",
		"http://nas.example-name.ts.net:7443",
		"https://nas.example-name.ts.net:7443/",
		"https://nas.example-name.ts.net:7443/#/actions",
		"https://nas.example-name.ts.net/v1/actions/reboot/run",
		"https://nas.example-name.ts.net?x=1",
		"https://nas.example-name.ts.net#x",
		"https://NAS.example-name.ts.net",
		"https://example.com",
		"https://ts.net",
		"https://.ts.net",
		"https://evil.example/nas.example-name.ts.net",
		"https://nas.example-name.ts.net.evil.example",
		"https://nas.example-name.ts.net@evil.example",
		"https://evil.example@nas.example-name.ts.net",
		"https://user:pw@nas.example-name.ts.net",
		"https://nas.example-name.ts.net:0",
		"https://nas.example-name.ts.net:07443",
		"https://nas.example-name.ts.net:65536",
		"https://nas.example-name.ts.net:999999",
		"https://nas.example-name.ts.net:",
		"https://nas.example-name.ts.net:port",
		"https://-nas.example-name.ts.net",
		"https://nas..ts.net",
		"https://nas.example_name.ts.net",
		"https://nas.example-name.ts.net\n",
		"https://nas.example-name.ts.net\x00",
		" https://nas.example-name.ts.net",
		"https://nas.example-name.ts.net ",
		"https://nas.exаmple.ts.net", // a Cyrillic а
		"https://nas.example-name.ts.net‮",
		"https://100.64.0.5:7443",
		"https://[fd7a:115c:a1e0::5]:7443",
		"https://localhost:7443",
		"javascript:alert(1)",
		"javascript://nas.example-name.ts.net/%0aalert(1)",
		"data:text/html,<script>alert(1)</script>",
		"file:///etc/passwd",
		"//nas.example-name.ts.net",
		"https:nas.example-name.ts.net",
		"https://" + strings.Repeat("a.", 130) + "ts.net",
		"https://" + strings.Repeat("a", 64) + ".ts.net",
	} {
		if err := checkServerURL(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestServerRules(t *testing.T) {
	server := func(label, url string) Config {
		c := Default()
		c.Servers = []Server{{Label: label, URL: url}}
		return c
	}
	for name, c := range map[string]struct {
		cfg  Config
		want string
	}{
		"no label":             {server("", "https://nas.example-name.ts.net"), "servers[0].label"},
		"a label with a break": {server("nas\nroot", "https://nas.example-name.ts.net"), "servers[0].label"},
		"a hidden character":   {server("nas‮", "https://nas.example-name.ts.net"), "servers[0].label"},
		"a long label":         {server(strings.Repeat("n", MaxLabelLen+1), "https://nas.example-name.ts.net"), "servers[0].label"},
		"no address":           {server("nas", ""), "servers[0].url"},
		"an address elsewhere": {server("nas", "https://example.com"), "servers[0].url"},
		"a script":             {server("nas", "javascript:alert(1)"), "servers[0].url"},
	} {
		if err := c.cfg.Validate(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	twice := Default()
	twice.Servers = []Server{{"a", "https://nas.example-name.ts.net"}, {"b", "https://nas.example-name.ts.net"}}
	if err := twice.Validate(); err == nil || !strings.Contains(err.Error(), "servers[1].url: listed twice") {
		t.Errorf("the same address twice: %v", err)
	}
	many := Default()
	for i := 0; i <= MaxServers; i++ {
		many.Servers = append(many.Servers, Server{Label: "s", URL: fmt.Sprintf("https://s%d.example-name.ts.net", i)})
	}
	if err := many.Validate(); err == nil || !strings.Contains(err.Error(), "servers: at most") {
		t.Errorf("too many: %v", err)
	}
	if _, err := Parse([]byte("[[servers]]\nlabel = \"nas\"\nurl = \"https://nas.example-name.ts.net\"\ntoken = \"x\"\n")); err == nil {
		t.Error("an unknown setting was accepted")
	}
}

// Which servers the page links to is the config file's decision alone.
func TestThePageCannotAddServers(t *testing.T) {
	path, opts := writeFiles(t, "[page_edits]\nenabled = true\n", "[[servers]]\nlabel = \"x\"\nurl = \"https://evil.example-name.ts.net\"\n")
	cfg, err := Load(path, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Servers) != 0 {
		t.Errorf("an edit from the page added a link: %+v", cfg.Servers)
	}
}
