package cli

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
)

// The command line does not link internal/managed, which brings the
// signature code: these are its enrol bound and the word of a private key
// file (a test pins both to managed's).
const (
	maxEnrolBytes  = 64 << 10
	privateKeyWord = "zoyya-signing-key"
)

// readSmall reads a file the person names, at most max bytes.
func readSmall(path string, max int64, what string) (string, *out.Error) {
	f, err := os.Open(path)
	if err != nil {
		return "", out.Usage("cannot read the %s %.256q", what, path)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return "", out.Usage("cannot read the %s %.256q", what, path)
	}
	if int64(len(b)) > max {
		return "", out.Usage("the %s %.256q is larger than %d bytes", what, path, max)
	}
	return string(b), nil
}

// managementArgs reads the files of `service management add`. A private
// key is refused here, before it leaves this process.
func managementArgs(c call) (api.ManagementArgs, *out.Error) {
	a := api.ManagementArgs{Policy: c.in.flags["policy"], Ownership: c.in.flags["ownership"]}
	if p := c.in.flags["enrol"]; p != "" {
		text, oe := readSmall(p, maxEnrolBytes, "enrol file")
		if oe != nil {
			return a, oe
		}
		a.Enrol = text
	}
	if list := c.in.flags["admin-key"]; list != "" {
		for _, p := range strings.Split(list, ",") {
			text, oe := readSmall(strings.TrimSpace(p), 64<<10, "admin key file")
			if oe != nil {
				return a, oe
			}
			if f := strings.Fields(text); len(f) > 0 && f[0] == privateKeyWord {
				return a, out.Errf(out.ManagedInvalid, "this is a private key; use the .pub file",
					"%.256q is a private key", p)
			}
			a.AdminKeys = append(a.AdminKeys, text)
		}
	}
	return a, nil
}

func runManagementAdd(c call) (Result, *out.Error) {
	if _, oe := c.names(0, 0, "no name"); oe != nil {
		return Result{}, oe
	}
	args, oe := managementArgs(c)
	if oe != nil {
		return Result{}, oe
	}
	return askManagement(c, "service management add", args, true)
}

func runManagementRemove(c call) (Result, *out.Error) {
	if _, oe := c.names(0, 0, "no name"); oe != nil {
		return Result{}, oe
	}
	return askManagement(c, "service management remove", nil, true)
}

func runManagementUpdate(c call) (Result, *out.Error) {
	if _, oe := c.names(0, 0, "no name"); oe != nil {
		return Result{}, oe
	}
	return askManagement(c, "service management update", nil, true)
}

func runManagementShow(c call) (Result, *out.Error) {
	if _, oe := c.names(0, 0, "no name"); oe != nil {
		return Result{}, oe
	}
	return askManagement(c, "service management show", nil, false)
}

func runManagementStatus(c call) (Result, *out.Error) {
	if _, oe := c.names(0, 0, "no name"); oe != nil {
		return Result{}, oe
	}
	return askManagement(c, "service management status", nil, false)
}

func runManagementCheck(c call) (Result, *out.Error) {
	if _, oe := c.names(0, 0, "no name"); oe != nil {
		return Result{}, oe
	}
	return askManagement(c, "service management check", nil, false)
}

// askManagement sends one management command to zoyyad and writes its
// answer.
func askManagement(c call, command string, args any, change bool) (Result, *out.Error) {
	dry := change && c.in.flags["dry-run"] == "true"
	timeout := readTimeout
	if change {
		timeout = changeTimeout
	}
	a := c.ask(command, args, dry, timeout)
	if a.err != nil {
		return Result{}, a.err
	}
	var d api.ManagementData
	if oe := decodeData(a.resp, &d); oe != nil {
		return Result{}, oe
	}
	res := Result{Data: a.resp.Data, Warnings: a.resp.Meta.Warnings, Text: managementText(command, d)}
	if dry {
		res.WouldNeed = a.resp.Meta.WouldNeed
		res.Text += "would need: " + needText(a.resp.Meta.WouldNeed) + "\n"
	}
	return res, nil
}

func managementText(command string, d api.ManagementData) string {
	w := kv{width: 10}
	switch {
	case d.DryRun:
		fmt.Fprintf(&w.b, "would %s management of this device\n", d.Action)
	case d.Action == "add":
		w.b.WriteString("This device is managed now.\n")
	case d.Action == "remove":
		w.b.WriteString("This device is no longer managed.\n")
		return w.b.String()
	case d.Action == "update" && d.Changed:
		fmt.Fprintf(&w.b, "Applied version %d of the policy.\n", d.Version)
	case d.Action == "update":
		w.b.WriteString("The held policy stays: nothing newer.\n")
	case command == "service management check" && d.Managed:
		w.b.WriteString("The device holds a policy that is fresh.\n")
	case !d.Managed:
		w.b.WriteString("This device is not managed.\n")
	}
	if d.Managed || d.DryRun {
		line := func(k, v string) {
			if v != "" {
				w.line(k, v)
			}
		}
		line("admin", d.Admin)
		line("ownership", d.Ownership)
		line("place", d.Place)
		if d.Version > 0 {
			w.line("policy", fmt.Sprintf("%s, version %d, issued %s", d.PolicyID, d.Version, d.IssuedAt))
		}
		line("max age", d.MaxAge)
		for i, k := range d.Keys {
			if i == 0 {
				w.line("keys", k)
			} else {
				w.more(k)
			}
		}
		line("device key", d.DeviceKey)
		line("linked", d.LinkedAt)
		line("fetched", d.Fetched)
		line("good", d.Good)
		line("result", d.Result)
		line("next pull", d.NextPull)
		if d.Managed {
			fresh := "fresh"
			switch {
			case d.Expired:
				fresh = "past its policy-max-age"
			case d.Stale:
				fresh = "stale: no good fetch for 7 days"
			}
			w.line("state", fresh)
		}
		if command == "service management show" {
			locked := fmt.Sprintf("%d rules", d.Rules)
			if d.Mode != "" {
				locked += ", mode " + d.Mode
			}
			if len(d.Settings) > 0 {
				locked += ", settings " + strings.Join(d.Settings, ", ")
			}
			w.line("locked", locked)
			line("reported", d.Reported)
			line("stopped", d.Stopped)
		}
	}
	if d.Limit != "" {
		w.b.WriteString("\n" + d.Limit + "\n")
	}
	if d.Release != "" {
		w.b.WriteString(d.Release + "\n")
	}
	return w.b.String()
}
