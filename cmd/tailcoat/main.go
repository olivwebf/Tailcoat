// Command tailcoat is the admin tool for a Tailcoat agent, run by the
// server's owner on the server.
//
//	tailcoat check                       say whether the web page can be served, and where
//	tailcoat job run ID -- COMMAND...    run a scheduled job and report how it went
//	tailcoat password set|clear|status   set the password that command actions ask for
//	tailcoat version                     print the version
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/olivwebf/tailcoat/internal/version"
)

const usage = `usage:
  tailcoat check [-config FILE]
      Say whether everything the web page needs is in place, what to change
      if not, and the address to open it at.
  tailcoat job run ID -- COMMAND [ARGS...]
      Run a scheduled job and report its result to the agent. ID is a
      [[jobs]] entry in the config. Put this in front of the command in a
      crontab line or a systemd unit.
  tailcoat password set | clear | status
      Set, remove or report the password the page asks for before it runs a
      command action. Only a hash is stored, readable by root alone. Run it
      with sudo. "set" prompts for the password twice; when its input is not
      a terminal it reads one line instead.
  tailcoat version
      Print the version.
`

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		if errors.Is(err, errUsage) {
			fmt.Fprint(os.Stderr, usage)
			os.Exit(2)
		}
		// A wrapped job's own exit status is passed on, with nothing
		// printed: the job has already said what it had to say.
		var status exitStatus
		if errors.As(err, &status) {
			os.Exit(int(status))
		}
		fmt.Fprintln(os.Stderr, "tailcoat:", err)
		os.Exit(1)
	}
}

var errUsage = errors.New("usage")

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	switch args[0] {
	case "check":
		return check(args[1:], out)
	case "job":
		if len(args) >= 2 && args[1] == "run" {
			return jobRun(args[2:], os.Stdin, out, os.Stderr)
		}
	case "password":
		return passwordCmd(args[1:], os.Stdin, out)
	case "version", "-version", "--version":
		if len(args) == 1 {
			fmt.Fprintf(out, "tailcoat %s\n", version.Agent)
			return nil
		}
	}
	return errUsage
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	return nil
}
