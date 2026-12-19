package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"web-edge-agent/cmd/attach/hostrecord"
	"web-edge-agent/internal/attach"
)

// recordRule writes the rule record of the agent's drift check: the table
// as the host prints it now, right after it was loaded. The check asks for
// the same listing later, so both texts come from the same nft.
func recordRule(ctx context.Context, e *env, path string) error {
	ctx, cancel := context.WithTimeout(ctx, commandTime)
	defer cancel()
	text, err := e.output(ctx, hostrecord.RuleCommand())
	if err == nil {
		err = hostrecord.WriteRule(path, text)
	}
	if err != nil {
		return fmt.Errorf("the host is attached, but the rule was not recorded in %s: %w", path, err)
	}
	return nil
}

// checkedLinux is the Linux redirect as the supervisor drives it: it can
// also tell whether its table is in place. The table as the host
// lists it is compared with the record "attach attach" wrote, the same
// comparison as the agent's drift check; with no record, the table must at
// least be listed. A table that is gone or changed is put back by the
// supervisor.
type checkedLinux struct {
	*attach.Linux
	e          *env
	record     string
	want       string
	wantSize   int64
	wantMod    time.Time
	wantCached bool
}

func (c *checkedLinux) loadWant() (string, error) {
	info, err := os.Stat(c.record)
	if err != nil {
		c.wantCached = false
		return "", err
	}
	age := time.Since(info.ModTime())
	stable := age > 100*time.Millisecond || age < -100*time.Millisecond
	if stable && c.wantCached && info.Size() == c.wantSize && info.ModTime().Equal(c.wantMod) {
		return c.want, nil
	}
	want, err := hostrecord.LoadRule(c.record)
	if err != nil {
		c.wantCached = false
		return "", err
	}
	c.want, c.wantSize, c.wantMod, c.wantCached = want, info.Size(), info.ModTime(), stable
	return want, nil
}

func (c *checkedLinux) RedirectInPlace(ctx context.Context) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTime)
	defer cancel()
	text, err := c.e.output(ctx, hostrecord.RuleCommand())
	if err != nil {
		tables, terr := c.e.output(ctx, hostrecord.TablesCommand())
		if terr == nil && !hostrecord.TableListed(tables) {
			return false, nil
		}
		return false, err
	}
	if c.record == "" {
		return true, nil
	}
	want, err := c.loadWant()
	if err != nil {
		return true, nil // nothing to compare with; the table is there
	}
	return text == want, nil
}

// linuxPlan builds the plan from -map, -fail-closed, -ipv6 and the bypass
// limit.
func linuxPlan(pairs []portPair, failClosed, ipv6 bool, limit attach.BypassLimit) attach.LinuxPlan {
	plan := attach.LinuxPlan{IPv6: ipv6, Limit: limit}
	for _, p := range pairs {
		plan.Sites = append(plan.Sites, attach.LinuxSite{Port: p.Public, FrontDoorPort: p.Loopback, FailClosed: failClosed})
	}
	return plan
}

func linuxCommand(ctx context.Context, e *env, verb string, args []string) error {
	fs := newFlags(e, verb)
	mapText := fs.String("map", "", "PUBLIC:FRONTDOOR[,..]: each public web port and the front door's loopback port for it")
	failClosed := new(bool)
	if verb != "detach" {
		failClosed = fs.Bool("fail-closed", false, "keep the port closed while the front door is down")
	}
	ipv6 := fs.Bool("ipv6", false, "add the same rule for IPv6; the web server must also answer on ::1")
	recordPath := new(string)
	if verb != "print" {
		// supervise takes the flag and writes nothing, so one argument
		// list serves the unit's attach and supervise lines.
		recordPath = fs.String("record", "", "file that holds the loaded rule text for the agent's drift check: attach writes it, detach removes it")
	}
	var probeText *string
	sup := &superviseOptions{}
	if verb == "supervise" {
		probeText, sup = superviseFlags(fs)
	} else {
		// attach and detach take the flags and use neither, so one
		// argument list serves every line of the unit.
		limitFlags(fs, &sup.limit)
	}
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	limit, err := checkLimit(sup.limit)
	if err != nil {
		return err
	}
	if *recordPath != "" && !filepath.IsAbs(*recordPath) {
		return fmt.Errorf("-record %q is not an absolute path", *recordPath)
	}
	pairs, err := parseMap(*mapText)
	if err != nil {
		return err
	}
	plan := linuxPlan(pairs, *failClosed, *ipv6, limit)
	// The plan is checked before anything runs.
	attachCmds, err := plan.AttachCommands()
	if err != nil {
		return err
	}
	// The guard table of a fail-closed boot goes in the transaction that
	// loads the redirect (guard.go).
	if attachCmds, err = unguarded(attachCmds); err != nil {
		return err
	}
	detachCmds, err := plan.DetachCommands()
	if err != nil {
		return err
	}
	detachCmds = append([]attach.Command{guardDetach()}, detachCmds...)
	switch verb {
	case "print":
		printCommands(e.stdout, "attach", attachCmds)
		printCommands(e.stdout, "detach", detachCmds)
		if *failClosed {
			// Fail closed: the rule stays, so there is no bypass.
			return nil
		}
		bypass, err := plan.BypassCommand()
		if err != nil {
			return err
		}
		printCommands(e.stdout, "supervisor, front door down: remove the redirect, limit new connections per source", []attach.Command{bypass})
		return nil
	case "attach":
		ctx = context.WithoutCancel(ctx)
		if err := attachGuarded(ctx, timed{e.runner, commandTime}, attachCmds, pairs, *failClosed); err != nil || *recordPath == "" {
			return err
		}
		return recordRule(ctx, e, *recordPath)
	case "detach":
		if err := runCommands(context.WithoutCancel(ctx), timed{e.runner, commandTime}, detachCmds); err != nil || *recordPath == "" {
			return err
		}
		// The host is no longer attached: there is nothing to compare.
		if err := os.Remove(*recordPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	case "supervise":
		if sup.probes, err = parseProbes(*probeText); err != nil {
			return err
		}
		sup.failClosed = *failClosed
		// One command each way, inside the bypass time.
		l := &attach.Linux{Plan: plan, Runner: timed{e.runner, attach.BypassTime}}
		return supervise(ctx, e, &checkedLinux{Linux: l, e: e, record: *recordPath}, sup)
	}
	return fmt.Errorf("unknown command %q", verb)
}
