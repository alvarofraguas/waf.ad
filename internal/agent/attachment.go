package agent

import (
	"context"
	"errors"
	"io/fs"
	"time"

	"web-edge-agent/cmd/attach/hostrecord"
	"web-edge-agent/internal/attach"
	"web-edge-agent/internal/checks"
)

// attachmentCheck is the scheduled comparison of the host's attachment with
// what "attach" recorded (SPEC.md section 12). It reads the record file
// again on every pass, because "attach" writes it again at every start, and
// hands the comparison to checks.LinuxAttachment or checks.WindowsAttachment.
// Any difference is one needs_help case. The agent repairs nothing.
type attachmentCheck struct {
	a    *Agent
	path string
}

func (c attachmentCheck) Name() string { return checks.RuleAttachDrift }

func (c attachmentCheck) Run() ([]checks.Finding, error) {
	a := c.a
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	// The supervisor takes the redirect out on purpose while the host is
	// bypassed, and that already has its own case. Its newest notice is
	// read first so the comparison knows which state to expect.
	a.readSupervisor(ctx)
	seen := a.st.SupervisorAt
	found, err := c.compare(ctx, a.host.State == HostBypassed)
	if len(found) > 0 {
		// A difference seen while the supervisor was changing the
		// redirect is not drift. The next pass compares again.
		a.readSupervisor(ctx)
		if !a.st.SupervisorAt.Equal(seen) {
			return nil, nil
		}
	}
	return found, err
}

func (c attachmentCheck) compare(ctx context.Context, bypassed bool) ([]checks.Finding, error) {
	a := c.a
	switch a.env.GOOS {
	case "linux":
		record, err := hostrecord.LoadRule(c.path)
		if err != nil {
			return nil, err
		}
		return checks.LinuxAttachment{Record: record, Found: func() (string, error) {
			text, err := a.foundRule(ctx)
			if bypassed && errors.Is(err, fs.ErrNotExist) {
				// Bypassed: the table is expected to be gone. A
				// table that is there is still compared.
				return record, nil
			}
			return text, err
		}}.Run()
	case "windows":
		// A web server that is not HTTP.sys: the record names one line of
		// one file per port, and the file itself is what is compared.
		if other, err := hostrecord.IsOther(c.path); err != nil {
			return nil, err
		} else if other {
			return c.compareOther(bypassed)
		}
		// Attached: the moved configuration. Not attached, or bypassed:
		// the recorded one, which is what the supervisor restores.
		expected, err := hostrecord.Expected(c.path)
		if err == nil && bypassed {
			expected, err = hostrecord.Load(c.path)
		}
		if err != nil {
			return nil, err
		}
		return checks.WindowsAttachment{Unit: expected.Site, Record: expected, Found: func() (attach.WindowsRecord, error) {
			return hostrecord.ReadHost(ctx, a.env.Output, a.env.getenv, expected.Site)
		}}.Run()
	}
	return nil, nil
}

// compareOther compares each configuration file of a listen-line record
// with the record: the loopback line while attached, the recorded file
// (by its SHA-256) while not attached or bypassed. A file that is in the
// other state, or in neither, is one needs_help case that names the file.
// It only reads.
func (c attachmentCheck) compareOther(bypassed bool) ([]checks.Finding, error) {
	rec, err := hostrecord.LoadOther(c.path)
	if err != nil {
		return nil, err
	}
	attached, err := hostrecord.OtherAttached(c.path)
	if err != nil {
		return nil, err
	}
	expected, found, file := hostrecord.OtherStates(rec, attached && !bypassed, hostrecord.ReadConfig)
	findings, err := checks.LinuxAttachment{Unit: rec.Ports[0].Service, Record: expected,
		Found: func() (string, error) { return found, nil }}.Run()
	for i := range findings {
		findings[i].Path = file
		findings[i].Reason = "The listen line of the web server's configuration file " + file +
			" no longer matches the agent's record. The host may be unfiltered. The agent does not repair it on its own."
	}
	return findings, err
}

// foundRule is the agent's table as the host lists it now. When the listing
// fails and the host's table list does not name the table, the table is
// gone: fs.ErrNotExist. Both commands only read.
func (a *Agent) foundRule(ctx context.Context) (string, error) {
	text, err := a.env.Output(ctx, hostrecord.RuleCommand())
	if err == nil {
		return text, nil
	}
	if tables, terr := a.env.Output(ctx, hostrecord.TablesCommand()); terr == nil && !hostrecord.TableListed(tables) {
		return "", fs.ErrNotExist
	}
	return "", err
}
