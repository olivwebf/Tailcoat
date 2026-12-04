package helper

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestReadCron(t *testing.T) {
	root := writeTree(t, map[string]string{
		"etc/crontab": `# /etc/crontab: system-wide crontab
SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin
MAILTO = "admin@example.com"
API_TOKEN=ENV_SECRET

17 *	* * *	root	cd / && run-parts --report /etc/cron.hourly
25 6	* * *	root	test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }
# 0 0 * * * root /usr/bin/commented-out
`,
		"etc/cron.d/backup": `0 3 * * * root PGPASSWORD=ASSIGN_SECRET /usr/bin/pg_dump -U admin --password=ARG_SECRET shop
*/5 * * * * www-data curl -u admin:CURL_SECRET https://example.com/cron
@daily deploy /usr/local/bin/tailcoat job run nightly-sync -- /srv/sync.sh --token=WRAPPED_SECRET
@reboot root /usr/local/bin/tailcoat job run -socket /run/x.sock boot-task /usr/local/bin/on-boot
0 4 * * 1-5 root "/opt/my app/run" --flag
`,
		"etc/cron.d/has.dot":              "0 0 * * * root /usr/bin/kept-because-cron.d-allows-dots\n",
		"etc/cron.d/.hidden":              "0 0 * * * root /usr/bin/hidden\n",
		"var/spool/cron/crontabs/alice":   "# m h dom mon dow command\nMAILTO=alice@example.com\n30 2 * * 0 /home/alice/bin/weekly.sh --key=USER_SECRET\n-0 1 * * * /home/alice/quiet\n",
		"var/spool/cron/crontabs/--evil":  "0 0 * * * /bin/evil\n",
		"var/spool/cron/bob":              "@hourly /usr/bin/fetchmail\n",
		"etc/cron.daily/logrotate":        "#!/bin/sh\n/usr/sbin/logrotate /etc/logrotate.conf\n",
		"etc/cron.daily/skipped.dpkg-old": "#!/bin/sh\n",
		"etc/cron.weekly/man-db":          "#!/bin/sh\n",
	})
	// A link in cron.d is not followed.
	os.WriteFile(filepath.Join(root, "outside"), []byte("0 0 * * * root /usr/bin/through-a-link\n"), 0o644)
	os.Symlink(filepath.Join(root, "outside"), filepath.Join(root, "etc/cron.d/link"))

	entries, truncated := ReadCron(root)
	if truncated {
		t.Error("truncated")
	}
	var got []string
	for _, e := range entries {
		got = append(got, fmt.Sprintf("%s|%s|%s|%s|%s|%s", e.Source, e.File, e.User, e.Schedule, e.Program, e.JobID))
	}
	want := []string{
		"crontab||root|17 * * * *|cd|",
		"crontab||root|25 6 * * *|test|",
		"cron.d|backup|root|0 3 * * *|/usr/bin/pg_dump|",
		"cron.d|backup|www-data|*/5 * * * *|curl|",
		"cron.d|backup|deploy|@daily|/srv/sync.sh|nightly-sync",
		"cron.d|backup|root|@reboot|/usr/local/bin/on-boot|boot-task",
		"cron.d|backup|root|0 4 * * 1-5|/opt/my app/run|",
		"cron.d|has.dot|root|0 0 * * *|/usr/bin/kept-because-cron.d-allows-dots|",
		"user||alice|30 2 * * 0|/home/alice/bin/weekly.sh|",
		"user||alice|0 1 * * *|/home/alice/quiet|",
		"user||bob|@hourly|/usr/bin/fetchmail|",
		"daily|logrotate|root||logrotate|",
		"weekly|man-db|root||man-db|",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("entries:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// No argument, and no environment setting, is in what is reported.
	data, _ := json.Marshal(entries)
	for _, secret := range []string{"SECRET", "password", "admin", "example.com", "MAILTO", "--", "through-a-link", "hidden", "evil", "commented"} {
		if strings.Contains(string(data), secret) {
			t.Errorf("the report contains %q: %s", secret, data)
		}
	}
}

func TestParseCrontabOddLines(t *testing.T) {
	text := strings.Join([]string{
		"",
		"   ",
		"* * * *",                   // too few fields
		"* * * * * root",            // no command
		"$(id) * * * * root /bin/x", // not a time field
		"* * * * * ro;ot /bin/x",    // not a user
		"@every5min root /bin/x",    // not a nickname cron knows
		"* * * * * root VAR=1",      // only an assignment
		"* * * * * root /bin/ok",
		"* * * * * root " + strings.Repeat("x", 300),
		"* * * * * root /bin/esc\x1b[2J",
		strings.Repeat("* ", 5) + "root /bin/" + strings.Repeat("y", maxCronLine),
		"0 0 1 JAN MON root /bin/names",
		"0 0 L * ? root /bin/extended",
	}, "\n")
	entries := parseCrontab(text, "crontab", "", "")
	if len(entries) != 6 {
		t.Fatalf("%d entries: %+v", len(entries), entries)
	}
	// A line that is only a setting is still a cron entry. It is listed,
	// with no word of it shown.
	if entries[0].Program != cronUnclear {
		t.Errorf("an entry that is only a setting = %+v", entries[0])
	}
	entries = entries[1:]
	if entries[0].Program != "/bin/ok" || len(entries[1].Program) > maxContainerText || strings.ContainsRune(entries[2].Program, 0x1b) ||
		entries[3].Schedule != "0 0 1 JAN MON" || entries[4].Program != "/bin/extended" {
		t.Errorf("entries = %+v", entries)
	}
	// A wrapper line that is not quite one is just a program.
	for cmd, want := range map[string][2]string{
		"tailcoat job run":                        {"tailcoat", ""},
		"tailcoat job run backup":                 {"tailcoat", ""},
		"tailcoat job run ../x -- /bin/y":         {"tailcoat", ""},
		"tailcoat job run backup -- /bin/y -p pw": {"/bin/y", "backup"},
		"tailcoat job run backup -- A=1 /bin/y":   {"/bin/y", "backup"},
		"/opt/tailcoat job run backup /bin/y":     {"/bin/y", "backup"},
		"not-tailcoat job run backup -- /bin/y":   {"not-tailcoat", ""},
		"A=1 B=2 /usr/bin/thing --secret":         {"/usr/bin/thing", ""},
		"'/usr/bin/quoted' x":                     {"/usr/bin/quoted", ""},
		// The review's case: a quoted setting with a space in it. The
		// word after the space is part of the secret, not the program.
		`PGPASSWORD="correct horse" /usr/bin/pg_dump shop`:         {"/usr/bin/pg_dump", ""},
		`PGPASSWORD='correct horse battery' pg_dump`:               {"pg_dump", ""},
		`A="x y" B='p q' C=r\ s /bin/three`:                        {"/bin/three", ""},
		`TOKEN="it's a secret" /bin/apostrophe`:                    {"/bin/apostrophe", ""},
		`KEY="half open /bin/never`:                                {cronUnclear, ""},
		`KEY='half open`:                                           {cronUnclear, ""},
		"NOW=$(date +%F) /bin/sub":                                 {cronUnclear, ""},
		"NOW=`date +%F` /bin/tick":                                 {cronUnclear, ""},
		`"/opt/my app/run" --flag`:                                 {"/opt/my app/run", ""},
		`tailcoat job run backup -- PW="two words" /bin/wrapped`:   {"/bin/wrapped", "backup"},
		`tailcoat job run backup -- PW="never closed /bin/wrapped`: {cronUnclear, "backup"},
		`/bin/first "unclosed argument`:                            {"/bin/first", ""},
		// The second review's cases: values that hold more shell than
		// a splitter can follow. No word of them is shown.
		`PASSWORD=${P:-hunter2 secretword} /usr/bin/job`:         {cronUnclear, ""},
		`PASSWORD="${P:-"hunter2 secretword"}" /usr/bin/job`:     {cronUnclear, ""},
		`tailcoat job run backup -- PW=${X:-aa bb} /usr/bin/job`: {cronUnclear, "backup"},
		`(TOKEN=abc123secret /usr/bin/job)`:                      {cronUnclear, ""},
		`{ TOKEN=abc123secret /usr/bin/job; }`:                   {cronUnclear, ""},
		`arr[0]=secretvalue /usr/bin/job`:                        {cronUnclear, ""},
		`PASS=<(echo two words) /usr/bin/job`:                    {cronUnclear, ""},
		`TOKEN=x;/usr/bin/job`:                                   {cronUnclear, ""},
		`TOKEN=x;/usr/bin/job secretarg`:                         {cronUnclear, ""},
		`TOKEN=x&&/usr/bin/job secretarg`:                        {cronUnclear, ""},
		`TOKEN=x|/usr/bin/job secretarg`:                         {cronUnclear, ""},
		`A=1 TOKEN=secret`:                                       {cronUnclear, ""},
		// A braced variable that is whole within its word is fine.
		`PATH=${HOME}/bin:/usr/bin /usr/bin/job`: {"/usr/bin/job", ""},
	} {
		program, id := cronProgram(strings.Fields(cmd))
		if program != want[0] || id != want[1] {
			t.Errorf("%q -> %q %q, want %q %q", cmd, program, id, want[0], want[1])
		}
	}
}

func TestReadCronBounds(t *testing.T) {
	var many strings.Builder
	for i := 0; i < MaxCronEntries+50; i++ {
		fmt.Fprintf(&many, "%d * * * * root /bin/job%d\n", i%60, i)
	}
	files := map[string]string{"etc/crontab": many.String(), "etc/cron.d/huge": strings.Repeat("0 0 * * * root /bin/big\n", maxCronFileSize/20)}
	entries, truncated := ReadCron(writeTree(t, files))
	if len(entries) != MaxCronEntries || !truncated {
		t.Errorf("%d entries, truncated %v", len(entries), truncated)
	}
	for _, e := range entries {
		if e.Program == "/bin/big" {
			t.Fatal("an oversized file was read")
		}
	}
	// A machine with no cron at all.
	if entries, truncated := ReadCron(t.TempDir()); len(entries) != 0 || truncated {
		t.Errorf("empty machine: %+v", entries)
	}
}

// A crontab that is there and cannot be read is a gap in the list, and the
// list says so instead of looking complete.
func TestReadCronUnreadable(t *testing.T) {
	root := writeTree(t, map[string]string{
		"etc/crontab":                   "0 3 * * * root /usr/local/bin/backup.sh\n",
		"var/spool/cron/crontabs/alice": "@daily /home/alice/sync\n",
	})
	if entries, truncated := ReadCron(root); len(entries) != 2 || truncated {
		t.Fatalf("to begin with: %d entries, truncated %v", len(entries), truncated)
	}
	if os.Geteuid() == 0 {
		t.Skip("root can read a file whatever its mode")
	}
	if err := os.Chmod(filepath.Join(root, "var/spool/cron/crontabs/alice"), 0); err != nil {
		t.Fatal(err)
	}
	entries, truncated := ReadCron(root)
	if len(entries) != 1 || !truncated {
		t.Errorf("with alice's crontab unreadable: %d entries, truncated %v", len(entries), truncated)
	}
}
