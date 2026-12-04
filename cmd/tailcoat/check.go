package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/user"
	"slices"
	"strings"
	"time"

	"github.com/olivwebf/tailcoat/internal/config"
	"github.com/olivwebf/tailcoat/internal/tailnet"
)

// agentUser is the account tailcoatd runs as.
const agentUser = "tailcoat"

// tailscaledDefaults is where tailscaled's settings are kept on Debian and
// Ubuntu. TS_PERMIT_CERT_UID goes here.
const tailscaledDefaults = "/etc/default/tailscaled"

// check says, one thing at a time, whether the web page can be served, what
// to change where it cannot, and the address to open it at. It changes
// nothing.
func check(args []string, out io.Writer) error {
	fs := newFlagSet("check")
	configPath := fs.String("config", config.DefaultPath, "")
	socket := fs.String("tailscaled", tailnet.DefaultSocket, "")
	iface := fs.String("interface", tailnet.DefaultInterface, "")
	defaults := fs.String("tailscaled-defaults", tailscaledDefaults, "")
	allowUnsafe := fs.Bool("allow-unsafe", false, "")
	if err := parse(fs, args); err != nil || fs.NArg() != 0 {
		return errUsage
	}

	problems := 0
	ok := func(format string, a ...any) { fmt.Fprintf(out, "  ok    "+format+"\n", a...) }
	no := func(format string, a ...any) {
		problems++
		fmt.Fprintf(out, "  NO    "+format+"\n", a...)
	}

	port := config.DefaultWebPort
	switch cfg, err := config.Load(*configPath, config.LoadOptions{AllowUnsafeFile: *allowUnsafe}); {
	case errors.Is(err, os.ErrNotExist):
		ok("no config file at %s; the page will show system statistics only", *configPath)
	case err != nil:
		no("the config does not load:\n%s", indent(err.Error()))
	default:
		port = cfg.Web.WebPort()
		ok("the config loads; the page is on port %d", port)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := tailnet.NewClient(*socket)
	self, err := c.Self(ctx)
	if err != nil {
		no("cannot reach tailscaled: %v\n        Is Tailscale installed and running? (systemctl status tailscaled)", err)
		return summary(out, problems, "")
	}
	if !self.Running {
		no("Tailscale is not connected. Run: sudo tailscale up")
		return summary(out, problems, "")
	}
	ok("Tailscale is connected")

	if self.DNSName == "" {
		no("this machine has no name on the tailnet. Turn on MagicDNS in the Tailscale admin console (DNS page)")
	} else {
		ok("this machine is %s on the tailnet", self.DNSName)
	}
	if self.DNSName != "" && !slices.Contains(self.CertDomains, self.DNSName) {
		no("HTTPS certificates are not enabled for the tailnet. Turn on \"HTTPS Certificates\" in the Tailscale admin console (DNS page)")
	} else if self.DNSName != "" {
		ok("HTTPS certificates are enabled for the tailnet")
	}

	var listenOn []netip.Addr
	for _, ip := range self.IPs {
		if err := interfaceHolds(*iface, ip); err == nil {
			listenOn = append(listenOn, ip)
		}
	}
	if len(listenOn) == 0 {
		no("no Tailscale address is on the %s interface. Tailscale in userspace networking mode is not supported", *iface)
	} else {
		ok("the page will listen on %s, on %s only", joinAddrs(listenOn), *iface)
	}

	switch uid, err := permittedCertUID(*defaults); {
	case err != nil:
		no("cannot read %s: %v", *defaults, err)
	case uid == "":
		no("the agent may not fetch the certificate. Add this line to %s:\n          TS_PERMIT_CERT_UID=%s\n        then: sudo systemctl restart tailscaled", *defaults, agentUser)
	case !sameUser(uid, agentUser):
		no("TS_PERMIT_CERT_UID in %s is %q, not %s. Only one user can be named; change it to %s if nothing else needs it,\n        then: sudo systemctl restart tailscaled", *defaults, uid, agentUser, agentUser)
	default:
		ok("the agent may fetch the certificate (TS_PERMIT_CERT_UID=%s)", uid)
	}

	// Run as the agent's own user, the check can try what the agent will
	// do. Root may always fetch the certificate, so its trying proves
	// nothing.
	if self.DNSName != "" && os.Geteuid() != 0 && slices.Contains(self.CertDomains, self.DNSName) {
		fmt.Fprintln(out, "        fetching the certificate; the first time can take a minute or two ...")
		certCtx, cancelCert := context.WithTimeout(context.Background(), tailnet.CertTimeout)
		defer cancelCert()
		if _, err := c.CertPair(certCtx, self.DNSName); err != nil {
			no("this user cannot fetch the certificate: %v", err)
		} else {
			ok("the certificate can be fetched as this user")
		}
	}

	url := ""
	if self.DNSName != "" {
		url = "https://" + self.DNSName
		if port != 443 {
			url += fmt.Sprintf(":%d", port)
		}
	}
	return summary(out, problems, url)
}

func summary(out io.Writer, problems int, url string) error {
	if problems > 0 {
		fmt.Fprintln(out)
		return fmt.Errorf("%d problem(s) to fix before the page can be served", problems)
	}
	fmt.Fprintf(out, "\nOpen %s from any device on your tailnet.\n", url)
	return nil
}

// permittedCertUID returns TS_PERMIT_CERT_UID as set in tailscaled's
// defaults file, or "" if it is not set. A missing file is not set.
func permittedCertUID(path string) (string, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	value := ""
	sc := bufio.NewScanner(io.LimitReader(f, 1<<20))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		line = strings.TrimPrefix(line, "export ")
		k, v, found := strings.Cut(line, "=")
		if !found || strings.TrimSpace(k) != "TS_PERMIT_CERT_UID" {
			continue
		}
		value = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	return value, sc.Err()
}

// sameUser reports whether v, a user name or number, is the account name.
func sameUser(v, name string) bool {
	if v == name {
		return true
	}
	u, err := user.Lookup(name)
	return err == nil && u.Uid == v
}

func interfaceHolds(iface string, ip netip.Addr) error {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return err
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return err
	}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Unmap() == ip {
			return nil
		}
	}
	return errors.New("not held")
}

func joinAddrs(list []netip.Addr) string {
	s := make([]string, len(list))
	for i, a := range list {
		s[i] = a.String()
	}
	return strings.Join(s, " and ")
}

func indent(s string) string {
	return "        " + strings.ReplaceAll(s, "\n", "\n        ")
}
