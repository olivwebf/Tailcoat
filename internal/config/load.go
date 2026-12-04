package config

import (
	"fmt"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/olivwebf/tailcoat/internal/safefile"
)

// DefaultPath is where the agent looks for its config when none is given.
const DefaultPath = "/etc/tailcoat/tailcoat.toml"

// MaxFileSize bounds how much of a config file is read.
const MaxFileSize = 1 << 20

// LoadOptions adjusts Load.
type LoadOptions struct {
	// AllowUnsafeFile skips the ownership and permission checks. It is
	// for development, where the config sits in a home directory.
	AllowUnsafeFile bool
	// EditsPath is the helper's file of settings changed from the page.
	// Empty means DefaultEditsPath.
	EditsPath string
}

// Load reads, decodes and validates the config file at path, then lays
// over it what has been changed from the page, if the file allows that.
func Load(path string, opts LoadOptions) (Config, error) {
	cfg, err := LoadFile(path, opts)
	if err != nil {
		return Config{}, err
	}
	return loadEdits(cfg, opts), nil
}

// LoadFile reads, decodes and validates the config file at path alone,
// without what has been changed from the page.
//
// Unless opts.AllowUnsafeFile is set, the file and its directory must be
// owned by root and not writable by group or others. The config is the
// allowlist for what the page can do, so the agent, which runs unprivileged,
// must not be able to rewrite it.
func LoadFile(path string, opts LoadOptions) (Config, error) {
	data, err := safefile.Read(path, safefile.Options{MaxSize: MaxFileSize, AllowUnsafe: opts.AllowUnsafeFile})
	if err != nil {
		return Config{}, err
	}
	cfg, err := Parse(data)
	if err != nil {
		return Config{}, fmt.Errorf("%s:\n%w", path, err)
	}
	return cfg, nil
}

// Parse decodes TOML and validates the result. Settings the file leaves out
// keep their defaults. A key the agent does not know is an error, so that a
// misspelled setting is reported and not silently ignored.
func Parse(data []byte) (Config, error) {
	cfg := Default()
	md, err := toml.Decode(string(data), &cfg)
	if err != nil {
		return Config{}, err
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, len(undecoded))
		for i, k := range undecoded {
			keys[i] = k.String()
		}
		sort.Strings(keys)
		return Config{}, fmt.Errorf("unknown setting: %s", strings.Join(keys, ", "))
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// IsNotExist reports whether err means the config file is missing.
func IsNotExist(err error) bool {
	return safefile.IsNotExist(err)
}
