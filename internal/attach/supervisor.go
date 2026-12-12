package attach

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// BypassTime is the section 16 default: the time of steady running before
// the redirect returns. A further failure doubles it, up to MaxBackoff.
const BypassTime = 5 * time.Second

const (
	// ProbeInterval is the time between two probes.
	ProbeInterval = time.Second
	// MissLimit is the number of consecutive missed probes that means the
	// front door is down. One slow answer is not a failure.
	MissLimit = 3
	// MaxBackoff caps the steady running asked for before a return.
	MaxBackoff = 10 * time.Minute
	// CheckEvery is how many probes apart a RedirectChecker is asked
	// whether the redirect is still in place.
	CheckEvery = 5
)

// RedirectChecker is a Redirect that can tell whether it is in place (S-55).
// Something else on the host may take it out while the host is filtering:
// a flushed nftables ruleset, a firewall service that reloads its own. The
// supervisor asks every CheckEvery probes while the redirect should be in
// and puts it back when it is not.
type RedirectChecker interface {
	RedirectInPlace(ctx context.Context) (bool, error)
}

// errRedirectGone is the notice of a redirect found missing and put back.
var errRedirectGone = errors.New("attach: the redirect was not in place; it was loaded again")

// Redirect is the thing the supervisor takes out and puts back: the nftables
// table on Linux, the site bindings on Windows. Remove also puts the
// per-source connection limit of the bypass in place and Restore takes it
// away, so a bypassed host is never an unlimited path.
type Redirect interface {
	Remove(ctx context.Context) error
	Restore(ctx context.Context) error
}

// BypassTicker is a Redirect whose bypass limit needs regular work while the
// host is bypassed (Windows: the firewall rule set). The supervisor calls it
// at every probe while the redirect is out.
type BypassTicker interface {
	BypassTick(ctx context.Context, now time.Time) error
}

// HostState is the supervisor's view of the host.
type HostState string

const (
	// Filtering: the redirect is in place.
	Filtering HostState = "ok"
	// Bypassed: the redirect is out, the per-source limit is in, and the
	// redirect returns after steady running.
	Bypassed HostState = "bypassed"
)

// ErrNoReturn is returned when the operator button cannot put the host back.
var ErrNoReturn = errors.New("attach: cannot return behind the front door")

// Notice is what the supervisor reports. The service around it marks the
// host and opens the one needs_help case; the supervisor does not talk to
// the agent and a dead agent changes nothing here.
type Notice struct {
	State HostState
	// FirstBypass is true on the notice that takes the host from filtering
	// to bypassed. One needs_help case opens on it.
	FirstBypass bool
	// Down is true while the front door is down: three probes in a row were
	// missed and none has been answered since.
	Down bool
	// ReturnAfter is set while the host is bypassed: the steady running the
	// front door must show before the redirect returns. It doubles with each
	// further failure.
	ReturnAfter time.Duration
	At          time.Time
	Err         error
}

// Supervisor is the bypass rule of section 6.4. It belongs to the front
// door's service unit. It is driven by probe results, so the same logic runs
// under a fake clock in tests.
//
// The front door is down after MissLimit consecutive missed probes and up
// again at the first answered one. Fail open: down removes the redirect; it
// returns once the front door has been up for the bypass time. A failure
// while bypassed, or soon after a return, doubles that time (capped at
// MaxBackoff), so a crash loop spends its time rate-limited and not moving
// in and out of the filter. Nothing waits for an operator; the operator's
// Return only skips the wait.
type Supervisor struct {
	// Redirect is what is removed and restored.
	Redirect Redirect
	// FailClosed keeps the redirect in place while the front door is down.
	FailClosed bool
	// Window is the bypass time. Zero means BypassTime.
	Window time.Duration
	// Interval is the time between probes in Run. Zero means ProbeInterval.
	Interval time.Duration
	// Notify receives each change. It must not block.
	Notify func(Notice)

	mu sync.Mutex
	// state is the host state. removed says whether the redirect is out;
	// the two differ only while a command is failing.
	state   HostState
	removed bool
	// misses counts consecutive missed probes. down is the debounced
	// result; noted is the value of down last reported for a fail-closed
	// site.
	misses int
	down   bool
	noted  bool
	// upSince is when the current run of the front door began.
	upSince time.Time
	// wait is the steady running asked for before the next return.
	wait time.Duration
	// probation ends one wait after the redirect returned. A failure before
	// then is a further failure and doubles the wait.
	probation time.Time
	// tickErr is the last bypass-limit error reported, so one fault is one
	// notice.
	tickErr string
	// sinceCheck counts the probes since the redirect was last checked;
	// checkErr is the last check error reported.
	sinceCheck int
	checkErr   string
}

// checkInPlace asks a RedirectChecker, every CheckEvery probes, whether the
// redirect that should be in is, and loads it again when it is not.
func (s *Supervisor) checkInPlace(ctx context.Context, now time.Time) {
	c, ok := s.Redirect.(RedirectChecker)
	if !ok {
		return
	}
	if s.sinceCheck++; s.sinceCheck < CheckEvery {
		return
	}
	s.sinceCheck = 0
	in, err := c.RedirectInPlace(ctx)
	text := ""
	switch {
	case err != nil:
		text = err.Error()
		if text != s.checkErr {
			s.notify(Notice{State: s.state, Down: s.down, At: now, Err: fmt.Errorf("attach: redirect check: %w", err)})
		}
	case !in:
		if err := s.Redirect.Restore(ctx); err != nil {
			text = err.Error()
			if text != s.checkErr {
				s.notify(Notice{State: s.state, Down: s.down, At: now, Err: fmt.Errorf("attach: the redirect is not in place and could not be loaded again: %w", err)})
			}
			break
		}
		s.notify(Notice{State: s.state, Down: s.down, At: now, Err: errRedirectGone})
	}
	s.checkErr = text
}

func (s *Supervisor) window() time.Duration {
	if s.Window > 0 {
		return s.Window
	}
	return BypassTime
}

// State reports the host state.
func (s *Supervisor) State() HostState {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == "" {
		return Filtering
	}
	return s.state
}

// ReturnAfter reports the steady running currently asked for before a
// return.
func (s *Supervisor) ReturnAfter() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.wait <= 0 {
		return s.window()
	}
	return s.wait
}

func (s *Supervisor) notify(n Notice) {
	if s.Notify != nil {
		s.Notify(n)
	}
}

// backoff doubles the wait, up to MaxBackoff.
func (s *Supervisor) backoff() {
	s.wait *= 2
	if s.wait > MaxBackoff {
		s.wait = MaxBackoff
	}
}

// Observe records one probe result and acts on it. answered is true when the
// front door completed the health request. It is called once per
// ProbeInterval.
func (s *Supervisor) Observe(ctx context.Context, answered bool, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == "" {
		s.state, s.upSince, s.wait = Filtering, now, s.window()
	}
	// failed is true at the observation that takes the front door from up
	// to down: the third miss in a row.
	failed := false
	if answered {
		if s.down {
			s.down, s.upSince = false, now
		}
		s.misses = 0
	} else {
		if s.misses < MissLimit {
			s.misses++
		}
		if s.misses >= MissLimit && !s.down {
			s.down, failed = true, true
		}
	}

	if s.FailClosed {
		// The rule stays. The site is unreachable until the front door
		// answers again. Nothing is removed and the host is not bypassed.
		if s.noted != s.down {
			s.noted = s.down
			s.notify(Notice{State: s.state, Down: s.down, At: now})
		}
		// The rule is always meant to be in: up, it filters; down, it
		// keeps the port closed.
		s.checkInPlace(ctx, now)
		return
	}

	switch s.state {
	case Filtering:
		if !s.down {
			if !now.Before(s.probation) {
				// Steady running past the probation: the next failure
				// is a first failure again.
				s.wait = s.window()
			}
			if !s.removed {
				s.checkInPlace(ctx, now)
			}
			return
		}
		// Fail open. The redirect is removed now; a failed removal is
		// tried again at the next observation.
		if !s.removed {
			if err := s.Redirect.Remove(ctx); err != nil {
				s.notify(Notice{State: s.state, Down: true, At: now, Err: fmt.Errorf("attach: remove redirect: %w", err)})
				return
			}
			s.removed = true
		}
		if now.Before(s.probation) {
			// The redirect had only just returned: a further failure.
			s.backoff()
		} else {
			s.wait = s.window()
		}
		s.state, s.tickErr = Bypassed, ""
		s.notify(Notice{State: s.state, FirstBypass: true, Down: true, ReturnAfter: s.wait, At: now})
		s.tick(ctx, now)
	case Bypassed:
		if failed {
			// A further failure before the front door stayed up for the
			// wait. The next try is later; no operator is needed.
			s.backoff()
			s.notify(Notice{State: s.state, Down: true, ReturnAfter: s.wait, At: now})
		}
		if !s.down && s.misses == 0 && now.Sub(s.upSince) >= s.wait {
			if err := s.Redirect.Restore(ctx); err != nil {
				s.notify(Notice{State: s.state, ReturnAfter: s.wait, At: now, Err: fmt.Errorf("attach: restore redirect: %w", err)})
			} else {
				s.removed = false
				s.state = Filtering
				s.probation = now.Add(s.wait)
				s.notify(Notice{State: s.state, At: now})
				return
			}
		}
		s.tick(ctx, now)
	}
}

// tick works the bypass limit of a Redirect that needs it. The first call
// comes at the observation that bypasses the host.
func (s *Supervisor) tick(ctx context.Context, now time.Time) {
	t, ok := s.Redirect.(BypassTicker)
	if !ok {
		return
	}
	text := ""
	if err := t.BypassTick(ctx, now); err != nil {
		text = err.Error()
		if text != s.tickErr {
			s.notify(Notice{State: s.state, Down: s.down, ReturnAfter: s.wait, At: now, Err: fmt.Errorf("attach: bypass limit: %w", err)})
		}
	}
	s.tickErr = text
}

// OperatorReturn is the operator button that puts a bypassed host back
// behind the front door without waiting out the backoff. It is refused while
// the front door is down: the redirect is never put in front of a listener
// that does not answer.
func (s *Supervisor) OperatorReturn(ctx context.Context, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != Bypassed {
		return fmt.Errorf("%w: the host is not bypassed", ErrNoReturn)
	}
	if s.down || s.misses > 0 {
		return fmt.Errorf("%w: the front door is down", ErrNoReturn)
	}
	if err := s.Redirect.Restore(ctx); err != nil {
		return fmt.Errorf("%w: %v", ErrNoReturn, err)
	}
	s.removed = false
	s.state = Filtering
	// The button is a fresh start: the next failure is a first failure.
	s.probation, s.wait = time.Time{}, s.window()
	s.notify(Notice{State: s.state, At: now})
	return nil
}

// Run probes the front door until ctx ends, once per Interval. probe reports
// whether the front door completed the health request; the service unit
// supplies it.
func (s *Supervisor) Run(ctx context.Context, probe func(context.Context) bool) {
	interval := s.Interval
	if interval <= 0 {
		interval = ProbeInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		s.Observe(ctx, probe(ctx), time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
