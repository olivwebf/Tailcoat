package security

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"
)

// record builds one login record in the layout the kernel's C library
// uses. Text longer than its field is cut, with no terminating NUL, as the
// real writers do.
func record(typ int, user, line, host string, at time.Time) []byte {
	b := make([]byte, utmpRecordSize)
	binary.LittleEndian.PutUint16(b[utmpTypeOffset:], uint16(int16(typ)))
	copy(b[utmpLineOffset:utmpLineOffset+utmpLineLen], line)
	copy(b[utmpUserOffset:utmpUserOffset+utmpUserLen], user)
	copy(b[utmpHostOffset:utmpHostOffset+utmpHostLen], host)
	binary.LittleEndian.PutUint32(b[utmpTimeOffset:], uint32(at.Unix()))
	return b
}

func writeFile(t *testing.T, root, name string, data []byte) {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

var noon = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

func TestParseRecords(t *testing.T) {
	var data []byte
	data = append(data, record(2, "reboot", "~", "6.8.0-generic", noon.Add(-48*time.Hour))...)
	data = append(data, record(typeUserProcess, "alice", "pts/0", "203.0.113.7", noon)...)
	data = append(data, record(8, "", "pts/0", "", noon.Add(time.Minute))...)
	data = append(data, make([]byte, 100)...) // a record cut short
	recs := ParseRecords(bytes.NewReader(data))
	if len(recs) != 3 {
		t.Fatalf("%d records", len(recs))
	}
	got := recs[1]
	if got.Type != typeUserProcess || got.User != "alice" || got.Line != "pts/0" || got.Host != "203.0.113.7" || !got.Time.Equal(noon) {
		t.Errorf("record = %+v", got)
	}
	if recs[2].Type != 8 || recs[2].User != "" {
		t.Errorf("logout record = %+v", recs[2])
	}
	if len(ParseRecords(strings.NewReader(""))) != 0 || len(ParseRecords(strings.NewReader("short"))) != 0 {
		t.Error("records from nothing")
	}
}

// What the other end typed at a login prompt goes into the record as it
// came. None of it may reach a phone as anything but plain, bounded text.
func TestParseRecordsHostileText(t *testing.T) {
	cases := map[string]string{
		"escape codes":     "\x1b[2J\x1b[31mroot",
		"a newline":        "root\nFAKE LINE",
		"invalid UTF-8":    "ro\xff\xfeot",
		"fills the field":  strings.Repeat("A", 64),
		"a NUL then more":  "root\x00hidden",
		"C1 controls":      "a\u0085b\u009bc",
		"right-to-left":    "abc\u202edef",
		"zero width":       "ro\u200bot\ufeff",
		"line separator":   "a\u2028b\u2029c",
		"delete character": "a\x7fb",
	}
	for name, text := range cases {
		recs := ParseRecords(bytes.NewReader(record(typeLoginProcess, text, text, strings.Repeat(text, 20), noon)))
		if len(recs) != 1 {
			t.Fatalf("%s: %d records", name, len(recs))
		}
		for field, s := range map[string]string{"user": recs[0].User, "line": recs[0].Line, "host": recs[0].Host} {
			if !utf8.ValidString(s) || len(s) > maxText {
				t.Errorf("%s: %s is not bounded UTF-8: %q", name, field, s)
			}
			for _, r := range s {
				if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == 0x2028 || r == 0x2029 {
					t.Errorf("%s: %s keeps an invisible character: %q", name, field, s)
				}
			}
			if strings.Contains(s, "hidden") {
				t.Errorf("%s: %s reads past the NUL: %q", name, field, s)
			}
		}
	}
	// A field with no NUL at all stops at its own end and does not run
	// into the next field.
	rec := ParseRecords(bytes.NewReader(record(typeUserProcess, strings.Repeat("u", 32), strings.Repeat("l", 32), "host", noon)))[0]
	if rec.Line != strings.Repeat("l", 32) || rec.User != strings.Repeat("u", 32) || rec.Host != "host" {
		t.Errorf("full fields = %+v", rec)
	}
}

func TestReadRecordTail(t *testing.T) {
	dir := t.TempDir()
	// More than fits: only the end is read, and that is said.
	perTail := maxTail / utmpRecordSize
	var data bytes.Buffer
	for i := 0; i < perTail+500; i++ {
		data.Write(record(typeLoginProcess, "x", "ssh:notty", "198.51.100.1", noon.Add(time.Duration(i)*time.Second)))
	}
	data.Write(make([]byte, 7)) // a partial record at the end
	writeFile(t, dir, "big", data.Bytes())
	recs, more, err := ReadRecordTail(filepath.Join(dir, "big"))
	if err != nil || !more || len(recs) != perTail {
		t.Fatalf("big file: %d records, more=%v, %v", len(recs), more, err)
	}
	if last := recs[len(recs)-1]; !last.Time.Equal(noon.Add(time.Duration(perTail+499) * time.Second)) {
		t.Errorf("the tail does not end at the last record: %v", last.Time)
	}
	if first := recs[0]; first.User != "x" || first.Host != "198.51.100.1" {
		t.Errorf("the tail does not start on a record boundary: %+v", first)
	}

	writeFile(t, dir, "small", record(typeUserProcess, "a", "tty1", "", noon))
	if recs, more, err := ReadRecordTail(filepath.Join(dir, "small")); err != nil || more || len(recs) != 1 {
		t.Errorf("small file: %d, %v, %v", len(recs), more, err)
	}
	writeFile(t, dir, "empty", nil)
	if recs, more, err := ReadRecordTail(filepath.Join(dir, "empty")); err != nil || more || len(recs) != 0 {
		t.Errorf("empty file: %d, %v, %v", len(recs), more, err)
	}
	// Not a file, missing, or a link to somewhere else: an error, not a
	// reading of whatever is there.
	if err := os.Symlink(filepath.Join(dir, "small"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"link", "missing", "."} {
		if recs, _, err := ReadRecordTail(filepath.Join(dir, name)); err == nil || recs != nil {
			t.Errorf("%s: read %d records, %v", name, len(recs), err)
		}
	}
}

const procTCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   114        0 20932 1 0000000000000000 100 0 0 10 0
   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 21503 1 0000000000000000 100 0 0 10 0
   2: 3500007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   101        0 18711 1 0000000000000000 100 0 0 10 0
   3: 0A00020F:0016 0A000202:D9A2 01 00000000:00000000 02:000A8B6E 00000000     0        0 30012 4 0000000000000000 20 4 31 10 -1
   4: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 21503 1 0000000000000000 100 0 0 10 0
`

const procTCP6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 21505 1 0000000000000000 100 0 0 10 0
   1: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 40001 1 0000000000000000 100 0 0 10 0
   2: 0000000000000000FFFF00000100007F:2382 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000    33        0 40002 1 0000000000000000 100 0 0 10 0
   3: B80D0120000000000000000001000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000    33        0 40003 1 0000000000000000 100 0 0 10 0
`

const procUDP = `   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  412: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 18710 2 0000000000000000 0
 1045: 00000000:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 19004 2 0000000000000000 0
 2000: 0A00020F:D431 08080808:0035 01 00000000:00000000 00:00000000 00000000   101        0 50001 2 0000000000000000 0
`

func TestParseSockets(t *testing.T) {
	names := func(uid uint32) string {
		return map[uint32]string{0: "root", 101: "systemd-resolve", 114: "mysql", 33: "www-data"}[uid]
	}
	got := portsFrom("tcp", first(ParseSockets(strings.NewReader(procTCP), "0A")), names, nil, DefaultEphemeral)
	want := []Port{
		{Proto: "tcp", Address: "127.0.0.1", Port: 3306, User: "mysql", Reach: ReachLocal},
		{Proto: "tcp", Address: "0.0.0.0", Port: 22, User: "root", Exposed: true, Reach: ReachAll},
		{Proto: "tcp", Address: "127.0.0.53", Port: 53, User: "systemd-resolve", Reach: ReachLocal},
	}
	if len(got) != len(want) {
		t.Fatalf("tcp ports = %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("tcp port %d = %+v, want %+v", i, got[i], want[i])
		}
	}

	got6 := portsFrom("tcp", first(ParseSockets(strings.NewReader(procTCP6), "0A")), names, nil, DefaultEphemeral)
	want6 := []Port{
		{Proto: "tcp", Address: "::", Port: 22, User: "root", Exposed: true, Reach: ReachAll},
		{Proto: "tcp", Address: "::1", Port: 8080, User: "", Reach: ReachLocal},
		// An IPv4 address in IPv6 dress is shown as the IPv4 address it
		// is, and loopback is still loopback.
		{Proto: "tcp", Address: "127.0.0.1", Port: 9090, User: "www-data", Reach: ReachLocal},
		// An address no interface is known to hold is taken to be on
		// the network.
		{Proto: "tcp", Address: "2001:db8::1", Port: 443, User: "www-data", Exposed: true, Reach: ReachNetwork},
	}
	if len(got6) != len(want6) {
		t.Fatalf("tcp6 ports = %+v", got6)
	}
	for i := range want6 {
		if got6[i] != want6[i] {
			t.Errorf("tcp6 port %d = %+v, want %+v", i, got6[i], want6[i])
		}
	}

	// A UDP socket that is connected to somewhere is a client, not a
	// listener.
	udp := portsFrom("udp", first(ParseSockets(strings.NewReader(procUDP), "07")), names, nil, DefaultEphemeral)
	if len(udp) != 2 || udp[0].Port != 53 || udp[0].Exposed || udp[1].Port != 68 || !udp[1].Exposed {
		t.Errorf("udp ports = %+v", udp)
	}
}

func TestParseSocketsOddInput(t *testing.T) {
	for name, text := range map[string]string{
		"empty":            "",
		"header only":      "  sl  local_address rem_address   st\n",
		"short line":       "0: 0100007F:0CEA 00000000:0000 0A\n",
		"address not hex":  "0: ZZZZZZZZ:0016 00000000:0000 0A 0:0 00:0 0 0 0 1\n",
		"address too long": "0: 0100007F00:0016 00000000:0000 0A 0:0 00:0 0 0 0 1\n",
		"port too big":     "0: 0100007F:FFFFF 00000000:0000 0A 0:0 00:0 0 0 0 1\n",
		"port zero":        "0: 0100007F:0000 00000000:0000 0A 0:0 00:0 0 0 0 1\n",
		"no colon":         "0: 0100007F0016 00000000:0000 0A 0:0 00:0 0 0 0 1\n",
		"uid not a number": "0: 0100007F:0016 00000000:0000 0A 0:0 00:0 0 root 0 1\n",
		"uid negative":     "0: 0100007F:0016 00000000:0000 0A 0:0 00:0 0 -1 0 1\n",
		"binary":           "\x00\x01\x02\xff\xfe\n\n\n",
		"very long line":   "0: " + strings.Repeat("A", 100000) + "\n",
	} {
		if got, _ := ParseSockets(strings.NewReader(text), "0A"); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// However many sockets the table holds, the result is bounded.
	var many strings.Builder
	for i := 1; i <= 5000; i++ {
		many.WriteString("0: 00000000:")
		many.WriteString(strings.ToUpper(strings.Repeat("0", 4-len(hex4(i))) + hex4(i)))
		many.WriteString(" 00000000:0000 0A 0:0 00:0 0 0 0 1\n")
	}
	if got, cut := ParseSockets(strings.NewReader(many.String()), "0A"); len(got) != 4*MaxPorts || !cut {
		t.Errorf("%d sockets from a huge table", len(got))
	}
}

func hex4(i int) string {
	const digits = "0123456789abcdef"
	var out []byte
	for ; i > 0; i /= 16 {
		out = append([]byte{digits[i%16]}, out...)
	}
	return string(out)
}

func testReader(root string) *Reader {
	return &Reader{root: root,
		sessions:  func(context.Context) ([]Login, bool) { return nil, false },
		firewalld: func(context.Context) (bool, bool) { return false, false },
		userName: func(uid uint32) string {
			if uid == 0 {
				return "root"
			}
			return "u"
		}}
}

func TestOverview(t *testing.T) {
	root := t.TempDir()
	var utmp, wtmp []byte
	utmp = append(utmp, record(2, "reboot", "~", "", noon.Add(-72*time.Hour))...)
	utmp = append(utmp, record(typeLoginProcess, "LOGIN", "tty1", "", noon.Add(-72*time.Hour))...)
	utmp = append(utmp, record(typeUserProcess, "alice", "pts/0", "203.0.113.7", noon)...)
	utmp = append(utmp, record(8, "", "pts/1", "", noon)...) // a session that ended
	wtmp = append(wtmp, record(typeUserProcess, "deploy", "pts/3", "10.0.0.5", noon.Add(-5*time.Hour))...)
	wtmp = append(wtmp, record(8, "", "pts/3", "", noon.Add(-4*time.Hour))...)
	wtmp = append(wtmp, record(typeUserProcess, "alice", "pts/0", "203.0.113.7", noon)...)
	writeFile(t, root, "var/run/utmp", utmp)
	writeFile(t, root, "var/log/wtmp", wtmp)
	writeFile(t, root, "etc/ufw/ufw.conf", []byte("# /etc/ufw/ufw.conf\n#\nENABLED=yes\nLOGLEVEL=low\n"))
	writeFile(t, root, "proc/net/tcp", []byte(procTCP))
	writeFile(t, root, "proc/net/tcp6", []byte(procTCP6))
	writeFile(t, root, "proc/net/udp", []byte(procUDP))

	o := testReader(root).Overview(context.Background())
	if !o.LoggedInKnown || !o.RecentLoginsKnown || len(o.LoggedIn) != 1 || o.LoggedIn[0].User != "alice" || o.LoggedIn[0].Host != "203.0.113.7" {
		t.Errorf("logged in = %+v", o.LoggedIn)
	}
	// Newest first, and only logins: not the boot or the logout.
	if len(o.RecentLogins) != 2 || o.RecentLogins[0].User != "alice" || o.RecentLogins[1].User != "deploy" {
		t.Errorf("recent logins = %+v", o.RecentLogins)
	}
	if o.Firewall.Kind != "ufw" || o.Firewall.Enabled == nil || !*o.Firewall.Enabled {
		t.Errorf("firewall = %+v", o.Firewall)
	}
	if !o.ListeningKnown || len(o.Listening) != 9 {
		t.Fatalf("listening = %+v", o.Listening)
	}
	// What other machines can reach comes first.
	exposed := 0
	for i, p := range o.Listening {
		if p.Exposed {
			if i != exposed {
				t.Errorf("an exposed port is listed after a local one: %+v", o.Listening)
			}
			exposed++
		}
	}
	if exposed != 4 || o.Listening[0].Port != 22 {
		t.Errorf("%d exposed, first %+v", exposed, o.Listening[0])
	}
	data, _ := json.Marshal(o)
	for _, want := range []string{`"logged_in":[{"user":"alice","line":"pts/0","host":"203.0.113.7","time":"2026-11-24T12:00:00Z"}]`,
		`"firewall":{"kind":"ufw","enabled":true}`, `"logged_in_known":true`, `"recent_logins_known":true`, `"listening_known":true`,
		`{"proto":"tcp","address":"0.0.0.0","port":22,"user":"root","exposed":true,"reach":"all"}`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("JSON lacks %s\n%s", want, data)
		}
	}
}

// With nothing to read, nothing is claimed: not "nobody is logged in", not
// "no firewall", not "no ports".
func TestOverviewWithNothingReadable(t *testing.T) {
	o := testReader(t.TempDir()).Overview(context.Background())
	if o.LoggedInKnown || o.RecentLoginsKnown || o.ListeningKnown || o.Firewall.Kind != "unknown" || o.Firewall.Enabled != nil {
		t.Errorf("overview of nothing = %+v", o)
	}
	data, _ := json.Marshal(o)
	want := `{"logged_in":[],"logged_in_known":false,"recent_logins":[],"recent_logins_known":false,"firewall":{"kind":"unknown"},"listening":[],"listening_known":false,"listening_truncated":false}`
	if string(data) != want {
		t.Errorf("JSON = %s", data)
	}
}

// A system with a history of logins and no record of current sessions:
// "who is logged in" is unknown, not "nobody".
func TestOverviewWithHistoryOnly(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "var/log/wtmp", record(typeUserProcess, "alice", "pts/0", "203.0.113.7", noon))
	o := testReader(root).Overview(context.Background())
	if o.LoggedInKnown || len(o.LoggedIn) != 0 || !o.RecentLoginsKnown || len(o.RecentLogins) != 1 {
		t.Errorf("history only = %+v", o)
	}
	root = t.TempDir()
	writeFile(t, root, "var/run/utmp", record(typeUserProcess, "alice", "pts/0", "", noon))
	o = testReader(root).Overview(context.Background())
	if !o.LoggedInKnown || len(o.LoggedIn) != 1 || o.RecentLoginsKnown || len(o.RecentLogins) != 0 {
		t.Errorf("sessions only = %+v", o)
	}
}

func TestFirewall(t *testing.T) {
	yes, no := true, false
	cases := []struct {
		name      string
		ufw       string
		firewalld [2]bool // active, known
		want      Firewall
	}{
		{"ufw on", "ENABLED=yes\n", [2]bool{}, Firewall{Kind: "ufw", Enabled: &yes}},
		{"ufw off", "ENABLED=no\n", [2]bool{}, Firewall{Kind: "ufw", Enabled: &no}},
		{"ufw quoted, spaced", "  ENABLED = \"YES\"  \n", [2]bool{}, Firewall{Kind: "ufw", Enabled: &yes}},
		{"ufw commented out", "#ENABLED=yes\n", [2]bool{}, Firewall{Kind: "unknown"}},
		{"ufw nonsense value", "ENABLED=maybe\n", [2]bool{}, Firewall{Kind: "ufw", Enabled: &no}},
		{"firewalld running", "", [2]bool{true, true}, Firewall{Kind: "firewalld", Enabled: &yes}},
		// firewalld installed and stopped says nothing about nftables.
		{"firewalld stopped", "", [2]bool{false, true}, Firewall{Kind: "unknown"}},
		{"neither", "", [2]bool{}, Firewall{Kind: "unknown"}},
	}
	for _, c := range cases {
		root := t.TempDir()
		if c.ufw != "" {
			writeFile(t, root, "etc/ufw/ufw.conf", []byte(c.ufw))
		}
		r := testReader(root)
		r.firewalld = func(context.Context) (bool, bool) { return c.firewalld[0], c.firewalld[1] }
		got := r.firewall(context.Background())
		if got.Kind != c.want.Kind || (got.Enabled == nil) != (c.want.Enabled == nil) || (got.Enabled != nil && *got.Enabled != *c.want.Enabled) {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
}

func TestOverviewIsReused(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "proc/net/tcp", []byte(procTCP))
	r := testReader(root)
	first := r.Overview(context.Background())
	os.Remove(filepath.Join(root, "proc/net/tcp"))
	if second := r.Overview(context.Background()); len(second.Listening) != len(first.Listening) || !second.ListeningKnown {
		t.Error("a second reading within the cache time went back to the files")
	}
}

func TestReadFailedLogins(t *testing.T) {
	root := t.TempDir()
	accounts := map[string]bool{"root": true, "alice": true}
	asked := map[string]int{}
	exists := func(name string) bool { asked[name]++; return accounts[name] }

	var data []byte
	add := func(user, host string, ago time.Duration) {
		data = append(data, record(typeLoginProcess, user, "ssh:notty", host, noon.Add(-ago))...)
	}
	add("root", "198.51.100.9", 50*time.Hour) // older than a day
	add("admin", "198.51.100.9", 10*time.Hour)
	add("root", "198.51.100.9", 9*time.Hour)
	add("root", "198.51.100.9", 8*time.Hour)
	add("hunter2-MyPassword!", "203.0.113.7", 2*time.Hour) // a password typed at the wrong prompt
	add("alice", "203.0.113.7", time.Hour)
	add("root", "", 30*time.Minute)                                            // a failed login at the console
	data = append(data, record(2, "reboot", "~", "", noon.Add(-time.Hour))...) // not an attempt
	writeFile(t, root, "var/log/btmp", data)

	got, err := ReadFailedLogins(root, noon, exists)
	if err != nil {
		t.Fatal(err)
	}
	if got.Last24h != 6 || got.More {
		t.Errorf("last 24h = %d, more = %v", got.Last24h, got.More)
	}
	if len(got.Recent) != 7 || got.Recent[0].User != "root" || got.Recent[0].Host != "" || !got.Recent[0].KnownUser {
		t.Fatalf("recent = %+v", got.Recent)
	}
	if got.Recent[1].User != "alice" || !got.Recent[1].KnownUser {
		t.Errorf("an attempt on a real account = %+v", got.Recent[1])
	}
	// The password, and the name that is not an account, are not passed on.
	for _, i := range []int{2, 5} {
		if got.Recent[i].User != "" || got.Recent[i].KnownUser {
			t.Errorf("attempt %d names something that is not an account: %+v", i, got.Recent[i])
		}
	}
	out, _ := json.Marshal(got)
	if strings.Contains(string(out), "hunter2") || strings.Contains(string(out), "admin") {
		t.Errorf("the summary carries what was typed: %s", out)
	}
	if len(got.TopHosts) != 2 || got.TopHosts[0] != (HostCount{Host: "198.51.100.9", Count: 3}) || got.TopHosts[1] != (HostCount{Host: "203.0.113.7", Count: 2}) {
		t.Errorf("top hosts = %+v", got.TopHosts)
	}
	// Each name is looked up once, however many attempts used it.
	if asked["root"] != 1 {
		t.Errorf("root was looked up %d times", asked["root"])
	}
	want := `"recent":[{"time":"2026-11-24T11:30:00Z","user":"root","known_user":true},{"time":"2026-11-24T11:00:00Z","user":"alice","known_user":true,"host":"203.0.113.7"},{"time":"2026-11-24T10:00:00Z","known_user":false,"host":"203.0.113.7"}`
	if !strings.Contains(string(out), want) {
		t.Errorf("JSON = %s", out)
	}
}

func TestReadFailedLoginsBounds(t *testing.T) {
	root := t.TempDir()
	none := func(string) bool { return false }
	// No record at all is an error, not "no failed logins".
	if _, err := ReadFailedLogins(root, noon, none); err == nil {
		t.Error("a missing record read as an empty one")
	}
	// An empty record is a real answer.
	writeFile(t, root, "var/log/btmp", nil)
	got, err := ReadFailedLogins(root, noon, none)
	if err != nil || got.Last24h != 0 || got.Recent == nil || got.TopHosts == nil {
		t.Errorf("empty record: %+v, %v", got, err)
	}

	// A server under attack: more in a day than is read. The count says
	// it is a floor, the lists stay short, and a record stamped in the
	// future is not counted as recent.
	perTail := maxTail / utmpRecordSize
	var data bytes.Buffer
	for i := 0; i < perTail+1000; i++ {
		host := "198.51.100." + string(rune('0'+i%10))
		data.Write(record(typeLoginProcess, "root", "ssh:notty", host, noon.Add(-time.Duration(perTail+1000-i)*time.Second)))
	}
	writeFile(t, root, "var/log/btmp", data.Bytes())
	got, err = ReadFailedLogins(root, noon, none)
	if err != nil || got.Last24h != perTail || !got.More || len(got.Recent) != MaxLogins || len(got.TopHosts) != 5 {
		t.Errorf("flood: last24h=%d more=%v recent=%d hosts=%d err=%v", got.Last24h, got.More, len(got.Recent), len(got.TopHosts), err)
	}

	future := append(record(typeLoginProcess, "root", "ssh:notty", "h", noon.Add(48*time.Hour)),
		record(typeLoginProcess, "root", "ssh:notty", "h", noon.Add(-time.Minute))...)
	writeFile(t, root, "var/log/btmp", future)
	if got, _ := ReadFailedLogins(root, noon, none); got.Last24h != 1 {
		t.Errorf("with a record from the future: last24h = %d", got.Last24h)
	}

	// The record replaced by a link is not followed.
	os.Remove(filepath.Join(root, "var/log/btmp"))
	writeFile(t, root, "elsewhere", record(typeLoginProcess, "root", "ssh:notty", "h", noon))
	if err := os.Symlink(filepath.Join(root, "elsewhere"), filepath.Join(root, "var/log/btmp")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFailedLogins(root, noon, none); err == nil {
		t.Error("a link in place of the record was followed")
	}
}

func TestClean(t *testing.T) {
	if got := Clean(strings.Repeat("é", 200)); len(got) > maxText || !utf8.ValidString(got) {
		t.Errorf("a long string of two-byte letters = %d bytes", len(got))
	}
	if got := Clean("plain-host.example.com"); got != "plain-host.example.com" {
		t.Errorf("plain text changed: %q", got)
	}
}

const loginctlList = `      2 1000 alice seat0 tty2  active no   -
     14 1000 alice -     pts/0 active no   -
     15 1001 deploy -     -     active no   -
     c1  120 gdm    seat0 tty1  online no   -
      7 1000 alice -     -     active no   -

5 sessions listed.
`

const loginctlShow = `Id=2
Name=alice
Timestamp=Mon 2026-11-23 08:00:00 UTC
TTY=tty2
Service=gdm-password
RemoteHost=
Class=user
State=active

Id=14
Name=alice
Timestamp=Tue 2026-11-24 12:00:00 UTC
TTY=pts/0
Service=sshd
RemoteHost=203.0.113.7
Class=user
State=active

Id=15
Name=deploy
Timestamp=Tue 2026-11-24 11:30:00 UTC
TTY=
Service=sshd
RemoteHost=10.0.0.5
Class=user
State=active

Id=c1
Name=gdm
Timestamp=Mon 2026-11-23 07:59:00 UTC
TTY=tty1
Service=gdm-launch-environment
Class=greeter
State=online

Id=7
Name=alice
Timestamp=Mon 2026-11-23 08:00:01 UTC
Service=systemd-user
Class=manager
State=active
`

func TestParseSessions(t *testing.T) {
	ids := parseSessionIDs([]byte(loginctlList))
	if strings.Join(ids, ",") != "2,14,15,c1,7" {
		t.Errorf("ids = %v", ids)
	}
	got := parseSessions([]byte(loginctlShow))
	want := []Login{
		{User: "alice", Line: "tty2", Time: time.Date(2026, 11, 23, 8, 0, 0, 0, time.UTC)},
		// No terminal: what started the session stands in for it.
		{User: "deploy", Line: "sshd", Host: "10.0.0.5", Time: time.Date(2026, 11, 24, 11, 30, 0, 0, time.UTC)},
		{User: "alice", Line: "pts/0", Host: "203.0.113.7", Time: noon},
	}
	if len(got) != len(want) {
		t.Fatalf("sessions = %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("session %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestParseSessionsOddInput(t *testing.T) {
	// An ID is passed back to loginctl as an argument, so only plain
	// ones are taken: nothing that could be read as an option.
	hostile := "SESSION UID USER\n4 sessions listed.\n8 root x\n-p 1000 x\n--property=Leader 1 x\n../1 1 x\n" + strings.Repeat("9", 64) + " 1 x\n\x00\x01 1 x\nlonely\n3 1000 ok\n3 1000 again\n"
	if ids := parseSessionIDs([]byte(hostile)); len(ids) != 1 || ids[0] != "3" {
		t.Errorf("ids = %q", ids)
	}
	var many strings.Builder
	for i := 0; i < 500; i++ {
		many.WriteString(hex4(i+1) + " 1000 u\n")
	}
	if ids := parseSessionIDs([]byte(many.String())); len(ids) != maxSessions {
		t.Errorf("%d ids", len(ids))
	}
	for name, text := range map[string]string{
		"empty":           "",
		"no class":        "Id=1\nName=u\nTimestamp=Tue 2026-11-24 12:00:00 UTC\nState=active\n",
		"closing":         "Id=1\nName=u\nTimestamp=Tue 2026-11-24 12:00:00 UTC\nClass=user\nState=closing\n",
		"no name":         "Id=1\nTimestamp=Tue 2026-11-24 12:00:00 UTC\nClass=user\nState=active\n",
		"no time":         "Id=1\nName=u\nClass=user\nState=active\n",
		"unreadable time": "Id=1\nName=u\nTimestamp=yesterday\nClass=user\nState=active\n",
		"not key=value":   "this is not what was expected\n\nat all\n",
	} {
		if got := parseSessions([]byte(text)); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// Text in an answer is cleaned like any other.
	got := parseSessions([]byte("Name=u\x1b[31m\nTTY=pts/0\nRemoteHost=evil\x07host\nTimestamp=Tue 2026-11-24 12:00:00 UTC\nClass=user\nState=active\n"))
	if len(got) != 1 || strings.ContainsAny(got[0].User+got[0].Host, "\x1b\x07") {
		t.Errorf("unclean session = %+v", got)
	}
	// More sessions than are listed: the newest are kept.
	var busy strings.Builder
	for i := 0; i < 50; i++ {
		busy.WriteString("Name=u\nTTY=pts/" + hex4(i+1) + "\nClass=user\nState=active\nTimestamp=Tue 2026-11-24 12:00:" + string(rune('0'+i/10)) + string(rune('0'+i%10)) + " UTC\n\n")
	}
	if got := parseSessions([]byte(busy.String())); len(got) != MaxLogins || got[len(got)-1].Time.Second() != 49 {
		t.Errorf("busy server: %d sessions", len(got))
	}
}

func TestOverviewPrefersTheLoginManager(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "var/run/utmp", record(typeUserProcess, "stale", "pts/9", "", noon))
	r := testReader(root)
	r.sessions = func(context.Context) ([]Login, bool) {
		return []Login{{User: "alice", Line: "pts/0", Time: noon}}, true
	}
	if o := r.Overview(context.Background()); !o.LoggedInKnown || len(o.LoggedIn) != 1 || o.LoggedIn[0].User != "alice" {
		t.Errorf("logged in = %+v", o.LoggedIn)
	}
	// The login manager saying nobody is logged in is an answer.
	r = testReader(root)
	r.sessions = func(context.Context) ([]Login, bool) { return nil, true }
	o := r.Overview(context.Background())
	if data, _ := json.Marshal(o); !o.LoggedInKnown || !strings.Contains(string(data), `"logged_in":[],"logged_in_known":true`) {
		t.Errorf("nobody logged in = %s", data)
	}
}

// A system that has moved its login history into a database may still have
// the old file, no longer written. It is not shown as the latest logins.
func TestOverviewIgnoresAStaleHistory(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "var/log/wtmp", record(typeUserProcess, "alice", "pts/0", "", noon.Add(-900*24*time.Hour)))
	writeFile(t, root, "var/log/wtmp.db", []byte("SQLite format 3\x00"))
	if o := testReader(root).Overview(context.Background()); o.RecentLoginsKnown || len(o.RecentLogins) != 0 {
		t.Errorf("recent logins = %+v", o.RecentLogins)
	}
}

// One gathering is bounded, and is not abandoned because the request that
// started it was: the answer is kept for whoever asks next.
func TestOverviewOutlivesItsRequest(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "proc/net/tcp", []byte(procTCP))
	r := testReader(root)
	var sawDeadline, sawCancelled bool
	r.sessions = func(ctx context.Context) ([]Login, bool) {
		_, sawDeadline = ctx.Deadline()
		sawCancelled = ctx.Err() != nil
		return []Login{{User: "alice", Time: noon}}, true
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	o := r.Overview(ctx)
	if !sawDeadline || sawCancelled || len(o.LoggedIn) != 1 || !o.ListeningKnown {
		t.Errorf("deadline %v, cancelled %v, overview %+v", sawDeadline, sawCancelled, o)
	}
}

func first(s []socket, _ bool) []socket { return s }

// The review's case: a local user opens hundreds of loopback listeners so
// that their own exposed one, later in the kernel's table, falls off the
// end. It stays, and the answer says that it is not the whole list.
func TestExposedListenerIsNotCrowdedOut(t *testing.T) {
	var table strings.Builder
	table.WriteString("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n")
	line := func(i int, addr string, port int) {
		fmt.Fprintf(&table, "%4d: %s:%04X 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 %d 1 0000000000000000 100 0 0 10 0\n", i, addr, port, 5000+i)
	}
	for i := 0; i < 5*MaxPorts; i++ {
		line(i, "0100007F", 10000+i) // 127.0.0.1
	}
	line(9999, "00000000", 31337) // 0.0.0.0, last in the table

	sockets, cut := ParseSockets(strings.NewReader(table.String()), "0A")
	if !cut {
		t.Error("a table with more listeners than are kept was not marked as cut")
	}
	found := false
	for _, s := range sockets {
		found = found || (s.addr.Port() == 31337 && !s.addr.Addr().IsLoopback())
	}
	if !found {
		t.Fatal("the exposed listener was left out")
	}

	// And through the whole overview.
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "proc/net"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "proc/net/tcp"), []byte(table.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	o := testReader(root).Overview(context.Background())
	if !o.ListeningKnown || !o.ListeningTruncated || len(o.Listening) != MaxPorts {
		t.Fatalf("known %v, truncated %v, %d ports", o.ListeningKnown, o.ListeningTruncated, len(o.Listening))
	}
	found = false
	for _, p := range o.Listening {
		found = found || (p.Port == 31337 && p.Exposed)
	}
	if !found {
		t.Error("the exposed listener is not in the overview")
	}
}
