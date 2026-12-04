package helper

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
)

const (
	// MaxCronEntries bounds how many cron entries are reported.
	MaxCronEntries = 200

	maxCronFiles    = 200
	maxCronFileSize = 256 << 10
	maxCronLine     = 8 << 10
)

// CronEntry is one scheduled command found in a crontab.
//
// A crontab line is a command line, and command lines are where passwords
// get written: "mysqldump -pSECRET", "curl -u user:pass". So an entry
// carries the schedule, the user and the name of the program, and nothing
// else of the command. Its arguments are never copied, and neither are the
// environment settings a crontab can hold.
type CronEntry struct {
	// Source says where the entry is: "crontab" for /etc/crontab, "cron.d"
	// for a file in /etc/cron.d, "user" for a user's own crontab, and
	// "hourly", "daily", "weekly" or "monthly" for a script in the
	// directory cron runs on that schedule.
	Source string `json:"source"`
	// File is the name of the file in /etc/cron.d or the script in a
	// schedule directory. Empty otherwise.
	File string `json:"file,omitempty"`
	// User is who the command runs as.
	User string `json:"user"`
	// Schedule is the five time fields as written, or a word such as
	// "@daily". Empty for a script in a schedule directory.
	Schedule string `json:"schedule,omitempty"`
	// Program is the first word of the command, after any environment
	// settings in front of it. For a job run through "tailcoat job run"
	// it is the program being wrapped.
	Program string `json:"program"`
	// JobID is the job's ID if the command is run through "tailcoat job
	// run", which is what links this entry to the job's reported results.
	JobID string `json:"job_id,omitempty"`
}

var (
	cronFieldPattern = regexp.MustCompile(`^[0-9A-Za-z*/,\-?LW#]{1,64}$`)
	cronUserPattern  = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}\$?$`)
	cronNamePattern  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	cronEnvPattern   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\s*=`)
	cronAssignment   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	cronJobIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

	cronNicknames = map[string]bool{"@reboot": true, "@yearly": true, "@annually": true, "@monthly": true,
		"@weekly": true, "@daily": true, "@midnight": true, "@hourly": true}
)

// ReadCron reads every crontab under root, which is "/" outside tests. The
// second result is true if there was more than is returned: too many
// entries, or a crontab that is there and could not be read.
func ReadCron(root string) ([]CronEntry, bool) {
	var out []CronEntry
	files := 0
	skipped := false
	read := func(path string) (string, bool) {
		if files >= maxCronFiles {
			skipped = true
			return "", false
		}
		files++
		text, ok := readSmallFile(path, maxCronFileSize)
		if !ok {
			// A file that is not there is not a gap. One that is
			// there and unreadable, or too big, is.
			if _, err := os.Lstat(path); err == nil {
				skipped = true
			}
		}
		return text, ok
	}

	if text, ok := read(filepath.Join(root, "etc/crontab")); ok {
		out = append(out, parseCrontab(text, "crontab", "", "")...)
	}
	for _, name := range listNames(filepath.Join(root, "etc/cron.d")) {
		if text, ok := read(filepath.Join(root, "etc/cron.d", name)); ok {
			out = append(out, parseCrontab(text, "cron.d", name, "")...)
		}
	}
	// Users' own crontabs: Debian and Ubuntu keep them in the first
	// place, Red Hat and others in the second. The file is named after
	// its user.
	for _, dir := range []string{"var/spool/cron/crontabs", "var/spool/cron"} {
		for _, name := range listNames(filepath.Join(root, dir)) {
			if !cronUserPattern.MatchString(name) {
				continue
			}
			if text, ok := read(filepath.Join(root, dir, name)); ok {
				out = append(out, parseCrontab(text, "user", "", name)...)
			}
		}
	}
	for _, period := range []string{"hourly", "daily", "weekly", "monthly"} {
		for _, name := range listNames(filepath.Join(root, "etc/cron."+period)) {
			// run-parts skips names with a dot, and so does this.
			if strings.Contains(name, ".") {
				continue
			}
			out = append(out, CronEntry{Source: period, File: name, User: "root", Program: name})
		}
	}
	truncated := skipped
	if len(out) > MaxCronEntries {
		out, truncated = out[:MaxCronEntries], true
	}
	return out, truncated
}

// listNames returns the names of the regular files in dir that have plain
// names, sorted. Anything else in the directory is ignored.
func listNames(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() && cronNamePattern.MatchString(e.Name()) {
			names = append(names, e.Name())
		}
		if len(names) >= maxCronFiles {
			break
		}
	}
	sort.Strings(names)
	return names
}

// readSmallFile reads a regular file of at most max bytes, without following
// a symbolic link in its last component.
func readSmallFile(path string, max int64) (string, bool) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", false
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() || info.Size() > max {
		return "", false
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(data)) > max {
		return "", false
	}
	return string(data), true
}

// parseCrontab reads one crontab. If owner is empty the file is in the
// system format, where a user name comes between the schedule and the
// command; otherwise every entry runs as owner.
func parseCrontab(text, source, file, owner string) []CronEntry {
	var out []CronEntry
	for _, line := range strings.Split(text, "\n") {
		if len(line) > maxCronLine {
			continue
		}
		line = strings.TrimSpace(line)
		// Some crons take a leading hyphen to mean "do not log this".
		line = strings.TrimPrefix(line, "-")
		if line == "" || strings.HasPrefix(line, "#") || cronEnvPattern.MatchString(line) {
			continue
		}
		fields := strings.Fields(line)
		schedule := ""
		switch {
		case strings.HasPrefix(fields[0], "@"):
			if !cronNicknames[fields[0]] {
				continue
			}
			schedule, fields = fields[0], fields[1:]
		case len(fields) >= 6:
			ok := true
			for _, f := range fields[:5] {
				ok = ok && cronFieldPattern.MatchString(f)
			}
			if !ok {
				continue
			}
			schedule, fields = strings.Join(fields[:5], " "), fields[5:]
		default:
			continue
		}
		user := owner
		if owner == "" {
			if len(fields) < 2 || !cronUserPattern.MatchString(fields[0]) {
				continue
			}
			user, fields = fields[0], fields[1:]
		}
		program, jobID := cronProgram(fields)
		if program == "" {
			continue
		}
		out = append(out, CronEntry{Source: source, File: file, User: user, Schedule: schedule, Program: program, JobID: jobID})
		if len(out) > MaxCronEntries {
			break
		}
	}
	return out
}

// cronUnclear stands for a command whose program cannot be told apart from
// what comes before it. The entry is still listed: a job that exists is not
// reported as nothing.
const cronUnclear = "(not shown)"

// cronProgram picks the program's name out of a command, and the job ID if
// the command is wrapped by "tailcoat job run". It returns the first word
// that is not an environment setting. Nothing after that word is looked at,
// except to see through the wrapper.
//
// The words are split the way a shell splits them, quotes and all. Splitting
// at spaces alone would take the second half of PASSWORD="two words" for the
// program and show it to every device on the tailnet. Where a setting's end cannot be
// told for certain, no word is shown at all.
func cronProgram(fields []string) (program, jobID string) {
	words, whole := shellWords(strings.Join(fields, " "))
	// skip drops leading environment settings. It reports false if one
	// of them might not end where it seems to, or if nothing is left.
	//
	// A setting's value can hold more shell than this splits: a command
	// to run, a default with a space in it, the end of one command and
	// the start of the next. Any sign of that and the next word may be
	// the rest of the value, not the program, so nothing is shown.
	skip := func(words []string) ([]string, bool) {
		for len(words) > 0 && cronAssignment.MatchString(words[0]) {
			w := words[0]
			if strings.ContainsAny(w, "`;&|<>()") || strings.Count(w, "{") != strings.Count(w, "}") {
				return nil, false
			}
			words = words[1:]
		}
		return words, len(words) > 0
	}
	// shown reports whether a word can be given as the program's name.
	// One with a setting inside it, or that opens a group, is the shell's
	// business and may carry a value.
	shown := func(w string) bool {
		return w != "" && !strings.Contains(w, "=") && !strings.HasPrefix(w, "(") && !strings.HasPrefix(w, "{")
	}
	if len(words) == 0 && whole {
		return "", ""
	}
	words, ok := skip(words)
	if !ok || !shown(words[0]) {
		return cronUnclear, ""
	}
	program = words[0]
	if filepath.Base(program) == "tailcoat" && len(words) >= 4 && words[1] == "job" && words[2] == "run" {
		rest := words[3:]
		for len(rest) >= 2 && strings.HasPrefix(rest[0], "-") && rest[0] != "--" {
			// The wrapper's own option and its value.
			rest = rest[2:]
		}
		if len(rest) >= 2 && cronJobIDPattern.MatchString(rest[0]) {
			id := rest[0]
			rest = rest[1:]
			if rest[0] == "--" {
				rest = rest[1:]
			}
			if rest, ok := skip(rest); ok && shown(rest[0]) {
				program, jobID = rest[0], id
			} else {
				program, jobID = cronUnclear, id
			}
		}
	}
	return cleanText(program), jobID
}

// shellWords splits the start of a command into words as a shell would:
// spaces separate them, except inside quotes or after a backslash, and the
// quotes themselves are dropped. If a quote is never closed, the words
// before it are returned and whole is false.
func shellWords(s string) (words []string, whole bool) {
	var word []byte
	in := false      // inside a word
	quote := byte(0) // the quote that is open, if any
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote == '\'':
			if c == '\'' {
				quote = 0
			} else {
				word = append(word, c)
			}
		case quote == '"':
			switch {
			case c == '"':
				quote = 0
			case c == '\\' && i+1 < len(s):
				i++
				word = append(word, s[i])
			default:
				word = append(word, c)
			}
		case c == '\'' || c == '"':
			quote, in = c, true
		case c == '\\' && i+1 < len(s):
			i++
			word, in = append(word, s[i]), true
		case c == ' ' || c == '\t':
			if in {
				words, word, in = append(words, string(word)), nil, false
			}
		default:
			word, in = append(word, c), true
		}
	}
	if quote != 0 {
		return words, false
	}
	if in {
		words = append(words, string(word))
	}
	return words, true
}
