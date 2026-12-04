package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/olivwebf/tailcoat/internal/password"
)

// passwordCmd sets, clears or reports the server's password. in is where a
// password is read from when it is not a terminal.
func passwordCmd(args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	if args[0] != "set" && args[0] != "clear" && args[0] != "status" {
		return errUsage
	}
	fs := newFlagSet("password")
	path := fs.String("file", password.DefaultPath, "")
	if err := parse(fs, args[1:]); err != nil {
		return errUsage
	}
	if fs.NArg() != 0 {
		if args[0] == "set" {
			return errors.New("do not put the password on the command line, where it is saved in your shell's history; run \"sudo tailcoat password set\" and type it when asked")
		}
		return errUsage
	}
	// The default file is root's. Another one is for trying things out.
	unsafe := *path != password.DefaultPath
	if !unsafe && os.Geteuid() != 0 {
		return errors.New("this must be run as root: sudo tailcoat password " + args[0])
	}

	switch args[0] {
	case "set":
		text, err := readNewPassword(in, out)
		if err != nil {
			return err
		}
		hash, err := password.Hash(text)
		if err != nil {
			return err
		}
		if err := password.Write(*path, hash); err != nil {
			return err
		}
		fmt.Fprintln(out, "Password set. It takes effect immediately: the page now asks for it before running a command action.")
		return nil
	case "clear":
		if _, err := password.Read(*path, unsafe); errors.Is(err, password.ErrNotSet) {
			fmt.Fprintln(out, "No password is set, so there is nothing to clear.")
			return nil
		}
		if err := password.Clear(*path); err != nil {
			return err
		}
		fmt.Fprintln(out, "Password cleared. Command actions now run without one.")
		return nil
	case "status":
		_, err := password.Read(*path, unsafe)
		switch {
		case errors.Is(err, password.ErrNotSet):
			fmt.Fprintln(out, "No password is set. Command actions run without one.")
		case err != nil:
			return fmt.Errorf("the password file cannot be used, so anything that needs the password is refused: %w", err)
		default:
			fmt.Fprintln(out, "A password is set. The page asks for it before running a command action.")
		}
		return nil
	}
	return errUsage
}

// readNewPassword asks for a password twice at a terminal, without showing
// it. From anything else, such as a pipe, it takes the first line.
func readNewPassword(in io.Reader, out io.Writer) (string, error) {
	f, isFile := in.(*os.File)
	if !isFile || !term.IsTerminal(int(f.Fd())) {
		line, err := bufio.NewReader(io.LimitReader(in, password.MaxLength+2)).ReadString('\n')
		if err != nil && err != io.EOF {
			return "", err
		}
		text := strings.TrimRight(line, "\r\n")
		return text, password.Check(text)
	}
	ask := func(prompt string) (string, error) {
		fmt.Fprint(out, prompt)
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(out)
		return string(b), err
	}
	first, err := ask("New password: ")
	if err != nil {
		return "", err
	}
	if err := password.Check(first); err != nil {
		return "", err
	}
	second, err := ask("Confirm password: ")
	if err != nil {
		return "", err
	}
	if first != second {
		return "", errors.New("the passwords do not match; nothing was changed")
	}
	return first, nil
}
