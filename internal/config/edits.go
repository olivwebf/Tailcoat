package config

import (
	"bytes"
	"fmt"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/olivwebf/tailcoat/internal/safefile"
)

// DefaultEditsPath is where the helper keeps the settings changed from the
// page. The helper, which runs as root, is the only thing that writes it.
const DefaultEditsPath = "/var/lib/tailcoat-helper/page-edits.toml"

// Limits on [page_edits].
const (
	MaxEditLogins   = 32
	MaxEditLoginLen = 254
)

// PageEdits controls whether the page may change some settings.
type PageEdits struct {
	// Enabled lets the page turn the sections listed in EditableSections
	// on and off, and add alert rules and logs of its own. Off by
	// default: with it on, whoever may open the page decides what the
	// page shows.
	Enabled bool `toml:"enabled"`
	// Logins, if not empty, are the only Tailscale accounts that may
	// change a setting. A tagged device belongs to no account and is then
	// never let in.
	Logins []string `toml:"logins"`
	// Actions lets the page add actions too, of any kind, and take away
	// those it added. Each time, the helper asks for the server's
	// password, and it adds nothing until one has been set. Off by
	// default, and separate from Enabled: an action can be a command
	// that runs as root.
	Actions bool `toml:"actions"`
}

// MayEdit reports whether the Tailscale account login may change settings
// from the page.
func (p PageEdits) MayEdit(login string) bool {
	if !p.Enabled {
		return false
	}
	if len(p.Logins) == 0 {
		return true
	}
	for _, l := range p.Logins {
		if login != "" && strings.EqualFold(l, login) {
			return true
		}
	}
	return false
}

// Section is a part of the page that can be turned on or off.
type Section struct {
	// ID is the name of its section in the config file.
	ID    string
	Label string
	// Shows says what turning it on lets every device on the tailnet
	// see.
	Shows string
}

// EditableSections are the parts of the page that [page_edits] lets the
// page turn on and off, in the order they are offered.
var EditableSections = []Section{
	{"containers", "Containers", "Every Docker container on the server, with its state and resource use."},
	{"timers", "Timers", "Every systemd timer, with its last and next run."},
	{"cron", "Cron entries", "Every cron entry of every user: its schedule and the name of its program."},
	{"updates", "Updates", "Which packages have updates waiting, and whether a reboot is required."},
	{"security", "Security", "Who is logged in, recent and failed logins, the firewall's rules and the listening ports."},
	{"hardware", "Hardware", "Temperatures, fan speeds, and the disks with the health each reports."},
	{"processes", "Processes", "The processes using the most CPU and memory: name, owner and unit, never arguments."},
	{"tailcoat_logs", "Tailcoat's own logs", "The agent's and helper's logs, and the audit log, which names who ran each action."},
}

// section returns the setting behind an editable section, or nil if id is
// not one.
func (c *Config) section(id string) *bool {
	switch id {
	case "containers":
		return &c.Containers.Enabled
	case "timers":
		return &c.Timers.Enabled
	case "cron":
		return &c.Cron.Enabled
	case "updates":
		return &c.Updates.Enabled
	case "security":
		return &c.Security.Enabled
	case "hardware":
		return &c.Hardware.Enabled
	case "processes":
		return &c.Processes.Enabled
	case "tailcoat_logs":
		return &c.TailcoatLogs.Enabled
	}
	return nil
}

// SectionEnabled reports whether an editable section is on.
func (c Config) SectionEnabled(id string) bool {
	p := c.section(id)
	return p != nil && *p
}

// Edits is what has been changed from the page. It is laid over the config
// file: the file says what the page may do, and Edits holds the choices
// made within that.
type Edits struct {
	// Sections turns editable sections on or off. A section not named
	// here is as the config file has it.
	Sections map[string]bool `toml:"sections"`
	// Alerts are rules added from the page. They follow the config
	// file's own.
	Alerts []Alert `toml:"alerts"`
	// Logs are logs added from the page: a unit's journal or a
	// container's log, never a file.
	Logs []Log `toml:"logs"`
	// Actions are actions added from the page. They take effect only
	// while the config file has [page_edits] actions on.
	Actions []Action `toml:"actions"`
}

// Clone returns a copy that shares nothing with e.
func (e Edits) Clone() Edits {
	out := Edits{Sections: make(map[string]bool, len(e.Sections))}
	for id, on := range e.Sections {
		out.Sections[id] = on
	}
	out.Alerts = append([]Alert(nil), e.Alerts...)
	out.Logs = append([]Log(nil), e.Logs...)
	for _, a := range e.Actions {
		a.Run = append([]string(nil), a.Run...)
		out.Actions = append(out.Actions, a)
	}
	return out
}

// Empty reports whether nothing has been changed from the page.
func (e Edits) Empty() bool {
	return len(e.Sections) == 0 && len(e.Alerts) == 0 && len(e.Logs) == 0 && len(e.Actions) == 0
}

// HasAction reports whether an action was added from the page.
func (e Edits) HasAction(id string) bool {
	for _, a := range e.Actions {
		if a.ID == id {
			return true
		}
	}
	return false
}

// HasAlert and HasLog report whether an entry was added from the page.
func (e Edits) HasAlert(id string) bool {
	for _, a := range e.Alerts {
		if a.ID == id {
			return true
		}
	}
	return false
}

func (e Edits) HasLog(id string) bool {
	for _, l := range e.Logs {
		if l.ID == id {
			return true
		}
	}
	return false
}

// check applies the rules that hold for page edits and not for the config
// file.
func (e Edits) check() error {
	var probe Config
	for id := range e.Sections {
		if probe.section(id) == nil {
			return fmt.Errorf("sections.%s: not a section the page can turn on or off", id)
		}
	}
	for i, l := range e.Logs {
		// A file can hold anything the agent's user can read. Which
		// files the tailnet may see is for the config file to say.
		if l.Path != "" {
			return fmt.Errorf("logs[%d].path: a log added from the page is a unit's journal or a container's log, not a file", i)
		}
	}
	return nil
}

// ParseEdits decodes the helper's file of page edits.
func ParseEdits(data []byte) (Edits, error) {
	var e Edits
	md, err := toml.Decode(string(data), &e)
	if err != nil {
		return Edits{}, err
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, len(undecoded))
		for i, k := range undecoded {
			keys[i] = k.String()
		}
		sort.Strings(keys)
		return Edits{}, fmt.Errorf("unknown setting: %s", strings.Join(keys, ", "))
	}
	if err := e.check(); err != nil {
		return Edits{}, err
	}
	return e, nil
}

// Encode returns the edits as the helper stores them.
func (e Edits) Encode() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString("# Settings changed from Tailcoat's page. tailcoat-helper writes this file;\n" +
		"# do not edit it by hand. Delete it to go back to what tailcoat.toml says.\n\n")
	if err := toml.NewEncoder(&buf).Encode(e); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// WithEdits returns the config with the edits laid over it, if the result
// is valid.
func (c Config) WithEdits(e Edits) (Config, error) {
	if err := e.check(); err != nil {
		return Config{}, err
	}
	out := c
	for id, on := range e.Sections {
		*out.section(id) = on
	}
	// The config file's entries come first, in a list of their own, so
	// that the file's are never altered through a shared array.
	out.Alerts = append(append([]Alert(nil), c.Alerts...), e.Alerts...)
	// A container's log added from the page counts only while the config
	// file has [containers] on, as actions do below.
	if !c.ContainersInFile() {
		var kept []Log
		for _, l := range e.Logs {
			if l.Container == "" {
				kept = append(kept, l)
			}
		}
		e.Logs = kept
	}
	out.Logs = append(append([]Log(nil), c.Logs...), e.Logs...)
	// Actions added from the page count only while the config file
	// allows them. If it stops allowing them they are left out, and the
	// page's other choices stand.
	if c.PageEdits.Actions {
		out.Actions = append(append([]Action(nil), c.Actions...), e.Actions...)
	} else {
		e.Actions = nil
	}
	if err := out.Validate(); err != nil {
		return Config{}, err
	}
	out.Edits = e
	out.edited, out.fileContainers = true, c.ContainersInFile()
	return out, nil
}

// ContainersInFile reports whether the config file itself has [containers]
// on, whatever the page has since chosen. It decides whether the page may
// add a container's log.
func (c Config) ContainersInFile() bool {
	if c.edited {
		return c.fileContainers
	}
	return c.Containers.Enabled
}

// loadEdits lays the helper's file of page edits over cfg. A file that is
// missing changes nothing. One that cannot be used also changes nothing,
// and the reason is kept in EditsProblem: a damaged file must not keep the
// agent or the helper from starting.
func loadEdits(cfg Config, opts LoadOptions) Config {
	if !cfg.PageEdits.Enabled {
		return cfg
	}
	edits, err := ReadEdits(opts)
	if err != nil {
		cfg.EditsProblem = err.Error()
		return cfg
	}
	merged, err := cfg.WithEdits(edits)
	if err != nil {
		cfg.EditsProblem = fmt.Sprintf("%s: %v", opts.editsPath(), err)
		return cfg
	}
	return merged
}

func (o LoadOptions) editsPath() string {
	if o.EditsPath == "" {
		return DefaultEditsPath
	}
	return o.EditsPath
}

// ReadEdits reads the helper's file of page edits. A missing file is no
// edits and no error.
func ReadEdits(opts LoadOptions) (Edits, error) {
	path := opts.editsPath()
	data, err := safefile.Read(path, safefile.Options{MaxSize: MaxFileSize, AllowUnsafe: opts.AllowUnsafeFile})
	if err != nil {
		if safefile.IsNotExist(err) {
			return Edits{}, nil
		}
		return Edits{}, err
	}
	edits, err := ParseEdits(data)
	if err != nil {
		return Edits{}, fmt.Errorf("%s: %v", path, err)
	}
	return edits, nil
}

// validatePageEdits checks [page_edits].
func (c Config) validatePageEdits(add func(format string, args ...any)) {
	if c.PageEdits.Actions && !c.PageEdits.Enabled {
		add("page_edits.actions: has no effect unless enabled = true")
	}
	if len(c.PageEdits.Logins) > MaxEditLogins {
		add("page_edits.logins: at most %d entries", MaxEditLogins)
	}
	for i, l := range c.PageEdits.Logins {
		ok := l != "" && len(l) <= MaxEditLoginLen
		for _, r := range l {
			ok = ok && r > 0x20 && r < 0x7f
		}
		if !ok {
			add("page_edits.logins[%d]: must be a Tailscale login such as alice@example.com", i)
		}
	}
}

// NewID makes an ID for an entry added from the page, from its label: the
// owner of a page-made entry never needs to see or choose one. taken says
// which IDs are in use.
func NewID(label string, taken func(id string) bool) string {
	var b strings.Builder
	dash := true // no leading hyphen, and no two in a row
	for _, r := range strings.ToLower(label) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			dash = false
		case !dash:
			b.WriteByte('-')
			dash = true
		}
		if b.Len() >= 40 {
			break
		}
	}
	base := strings.Trim(b.String(), "-")
	if base == "" || strings.HasPrefix(base, OwnLogPrefix) {
		base = "page-" + base
		base = strings.TrimSuffix(base, "-")
	}
	id := base
	for n := 2; taken(id); n++ {
		id = fmt.Sprintf("%s-%d", base, n)
	}
	return id
}

// EditProblem turns the reason an edit was not valid into a sentence for
// the person who made it. list is the config list the edit added to, such
// as "alerts": the first complaint about that list is the one about the
// new entry's content, with the entry's place in the list left out.
func EditProblem(err error, list string) string {
	lines := strings.Split(err.Error(), "\n")
	for _, line := range lines {
		if rest, ok := strings.CutPrefix(line, list+"["); ok {
			if i := strings.Index(rest, "]"); i >= 0 {
				return strings.TrimLeft(rest[i+1:], ". ")
			}
		}
	}
	return lines[0]
}
