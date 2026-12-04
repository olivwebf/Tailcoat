package main

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakeTailscaled(t *testing.T, status string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tailscaled.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/localapi/v0/status" {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, status)
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return path
}

func TestCheck(t *testing.T) {
	dir := t.TempDir()
	noConfig := filepath.Join(dir, "missing.toml")
	defaults := filepath.Join(dir, "tailscaled")

	cases := []struct {
		name     string
		status   string // "" means tailscaled is not there
		defaults string
		want     []string
		problems bool
	}{
		{
			name:     "tailscaled not running",
			want:     []string{"NO    cannot reach tailscaled"},
			problems: true,
		},
		{
			name:     "logged out",
			status:   `{"BackendState":"NeedsLogin"}`,
			want:     []string{"NO    Tailscale is not connected"},
			problems: true,
		},
		{
			name:   "no certificates, no permission, no interface",
			status: `{"BackendState":"Running","TailscaleIPs":["100.101.102.103"],"Self":{"DNSName":"server.tail1234.ts.net."}}`,
			want: []string{
				"ok    no config file",
				"ok    Tailscale is connected",
				"ok    this machine is server.tail1234.ts.net",
				"NO    HTTPS certificates are not enabled",
				"NO    no Tailscale address is on the tailcoat-none0 interface",
				"NO    the agent may not fetch the certificate",
				"TS_PERMIT_CERT_UID=tailcoat",
			},
			problems: true,
		},
		{
			name:     "someone else may fetch certificates",
			status:   `{"BackendState":"Running","TailscaleIPs":["100.101.102.103"],"Self":{"DNSName":"server.tail1234.ts.net."},"CertDomains":["server.tail1234.ts.net"]}`,
			defaults: "PORT=41641\nTS_PERMIT_CERT_UID=caddy\n",
			want: []string{
				"ok    HTTPS certificates are enabled",
				`NO    TS_PERMIT_CERT_UID in ` + defaults + ` is "caddy", not tailcoat`,
			},
			problems: true,
		},
		{
			name:     "no MagicDNS",
			status:   `{"BackendState":"Running","TailscaleIPs":["100.101.102.103"],"Self":{"DNSName":""}}`,
			defaults: `TS_PERMIT_CERT_UID="tailcoat"`,
			want: []string{
				"NO    this machine has no name on the tailnet",
				"ok    the agent may fetch the certificate (TS_PERMIT_CERT_UID=tailcoat)",
			},
			problems: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			socket := filepath.Join(dir, "absent.sock")
			if tc.status != "" {
				socket = fakeTailscaled(t, tc.status)
			}
			os.Remove(defaults)
			if tc.defaults != "" {
				if err := os.WriteFile(defaults, []byte(tc.defaults), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			var out bytes.Buffer
			err := run([]string{"check", "-config", noConfig, "-tailscaled", socket,
				"-interface", "tailcoat-none0", "-tailscaled-defaults", defaults}, &out)
			if (err != nil) != tc.problems {
				t.Fatalf("err = %v\n%s", err, out.String())
			}
			for _, w := range tc.want {
				if !strings.Contains(out.String(), w) {
					t.Errorf("output lacks %q:\n%s", w, out.String())
				}
			}
			if strings.Contains(out.String(), "Open https://") && tc.problems {
				t.Errorf("an address was offered while things are wrong:\n%s", out.String())
			}
		})
	}
}

func TestPermittedCertUID(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		"":                                  "",
		"# TS_PERMIT_CERT_UID=tailcoat\n":   "",
		"TS_PERMIT_CERT_UID=tailcoat":       "tailcoat",
		"export TS_PERMIT_CERT_UID='998'\n": "998",
		"TS_PERMIT_CERT_UID=a\nTS_PERMIT_CERT_UID=b\n": "b",
		"FLAGS=\"TS_PERMIT_CERT_UID=x\"\n":             "",
	}
	for in, want := range cases {
		path := filepath.Join(dir, "d")
		if err := os.WriteFile(path, []byte(in), 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := permittedCertUID(path)
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v; want %q", in, got, err, want)
		}
	}
	if got, err := permittedCertUID(filepath.Join(dir, "none")); got != "" || err != nil {
		t.Errorf("missing file: %q, %v", got, err)
	}
}
