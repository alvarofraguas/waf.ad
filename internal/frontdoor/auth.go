package frontdoor

import (
	"crypto/hmac"
	"crypto/sha256"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// ident is a keyed hash of an account name, a cookie, or a captured value.
// The tables hold these, never the value itself.
type ident [16]byte

func keyed(key []byte, kind string, parts ...string) (out [32]byte) {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(kind))
	for _, p := range parts {
		mac.Write([]byte{0})
		mac.Write([]byte(p))
	}
	copy(out[:], mac.Sum(nil))
	return out
}

func identOf(key []byte, kind, value string) (id ident) {
	h := keyed(key, kind, value)
	copy(id[:], h[:16])
	return id
}

func accountIdent(key []byte, account string) ident {
	return identOf(key, "account", strings.ToLower(strings.TrimSpace(account)))
}

// AuthEvent is a threshold the login counter crossed.
type AuthEvent struct {
	Rule    string
	Account string
	Source  netip.Addr
	Count   int
}

// Auth is the login counter (section 8). It counts the site's own login
// responses as the front door relayed them. It never sees a password: it is
// given an account name, a source, and whether the response was a failure.
type Auth struct {
	mu  sync.Mutex
	key []byte

	sources  map[netip.Addr][]time.Time // recent failures per source
	blocked  map[netip.Addr]time.Time   // reject_auth until
	accounts map[ident]*accountFails
	known    map[ident]int64 // (account, source) -> last success, unix seconds
	spray    sprayWindow
	pending  map[ident]pendingStep
}

type accountFails struct {
	start    time.Time
	failures int
	sources  map[netip.Addr]bool
	alerted  bool
}

type sprayWindow struct {
	start    time.Time
	sources  map[netip.Addr]int
	accounts map[ident]bool
	alerted  bool
}

type pendingStep struct {
	deadline time.Time
	account  string
	source   netip.Addr
}

const (
	maxAccounts = 1 << 14
	maxKnown    = 1 << 16
	maxPending  = 1 << 12
	maxPerSet   = 1 << 12
)

// NewAuth returns an empty counter keyed with key.
func NewAuth(key []byte) *Auth {
	return &Auth{
		key:      key,
		sources:  map[netip.Addr][]time.Time{},
		blocked:  map[netip.Addr]time.Time{},
		accounts: map[ident]*accountFails{},
		known:    map[ident]int64{},
		pending:  map[ident]pendingStep{},
	}
}

func (a *Auth) knownKey(account string, src netip.Addr) ident {
	return identOf(a.key, "known", strings.ToLower(strings.TrimSpace(account))+"\x00"+sourceKey(src).String())
}

// Blocked reports whether authentication attempts from src are refused now.
// A trusted network is never refused.
func (a *Auth) Blocked(cfg *Config, src netip.Addr, now time.Time) bool {
	if cfg.Trusted(src) {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	key := sourceKey(src)
	until, ok := a.blocked[key]
	if ok && !now.Before(until) { // the timed action ran out on its own clock
		delete(a.blocked, key)
		ok = false
	}
	return ok
}

// Unblock removes a reject_auth. An operator button does this.
func (a *Auth) Unblock(src netip.Addr) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.blocked, sourceKey(src))
}

// Known reports whether src is a known source for the account: it succeeded
// for that account inside the known-source memory, or it is on the trusted
// network.
func (a *Auth) Known(cfg *Config, account string, src netip.Addr, now time.Time) bool {
	if cfg.Trusted(src) {
		return true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.isKnown(cfg, account, src, now)
}

func (a *Auth) isKnown(cfg *Config, account string, src netip.Addr, now time.Time) bool {
	at, ok := a.known[a.knownKey(account, src)]
	return ok && now.Sub(time.Unix(at, 0)) < cfg.KnownSourceFor
}

// Failure counts one failed attempt and returns the thresholds it crossed.
// arm is false when the per-source action is not reject_auth, so the source
// is reported but not refused.
func (a *Auth) Failure(cfg *Config, account string, src netip.Addr, now time.Time, arm bool) []AuthEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	var events []AuthEvent
	key := sourceKey(src)

	// One source, N failures inside the window.
	if !cfg.Trusted(src) {
		if _, ok := a.sources[key]; !ok && len(a.sources) >= maxSources {
			for k, times := range a.sources {
				if len(times) == 0 || now.Sub(times[len(times)-1]) >= cfg.LoginWindow {
					delete(a.sources, k)
				}
			}
			for k := range a.sources {
				if len(a.sources) < maxSources {
					break
				}
				delete(a.sources, k)
			}
		}
		times := a.sources[key]
		keep := times[:0]
		for _, t := range times {
			if now.Sub(t) < cfg.LoginWindow {
				keep = append(keep, t)
			}
		}
		keep = append(keep, now)
		if len(keep) >= cfg.LoginFailures {
			if arm {
				if len(a.blocked) >= maxSources {
					for k, until := range a.blocked {
						if !now.Before(until) {
							delete(a.blocked, k)
						}
					}
				}
				if len(a.blocked) < maxSources {
					a.blocked[key] = now.Add(cfg.RejectAuthFor)
				}
			}
			events = append(events, AuthEvent{Rule: RuleLoginAbuse, Account: account, Source: src, Count: len(keep)})
			keep = keep[:0]
		}
		a.sources[key] = keep
	}

	if account != "" {
		id := accountIdent(a.key, account)
		// Several sources failing the same account.
		acc := a.accounts[id]
		if acc != nil && now.Sub(acc.start) >= cfg.AccountWindow {
			acc = nil
		}
		if acc == nil {
			if len(a.accounts) >= maxAccounts {
				for k, old := range a.accounts {
					if now.Sub(old.start) >= cfg.AccountWindow {
						delete(a.accounts, k)
					}
				}
				for k := range a.accounts {
					if len(a.accounts) < maxAccounts {
						break
					}
					delete(a.accounts, k)
				}
			}
			acc = &accountFails{start: now, sources: map[netip.Addr]bool{}}
			a.accounts[id] = acc
		}
		acc.failures++
		if len(acc.sources) < maxPerSet {
			acc.sources[key] = true
		}
		if !acc.alerted && acc.failures >= cfg.AccountFailures && len(acc.sources) >= cfg.AccountSources {
			acc.alerted = true
			events = append(events, AuthEvent{Rule: RuleLoginAccount, Account: account, Source: src, Count: acc.failures})
		}

		// Many sources, each under the per-source count, against many
		// accounts.
		sp := &a.spray
		if sp.sources == nil || now.Sub(sp.start) >= cfg.SprayWindow {
			*sp = sprayWindow{start: now, sources: map[netip.Addr]int{}, accounts: map[ident]bool{}}
		}
		if _, ok := sp.sources[key]; ok || len(sp.sources) < maxPerSet {
			sp.sources[key]++
		}
		if len(sp.accounts) < maxPerSet {
			sp.accounts[id] = true
		}
		if !sp.alerted && len(sp.accounts) >= cfg.SprayAccounts {
			quiet := 0
			for _, n := range sp.sources {
				if n < cfg.LoginFailures {
					quiet++
				}
			}
			if quiet >= cfg.SpraySources {
				sp.alerted = true
				events = append(events, AuthEvent{Rule: RuleLoginSpray, Source: src, Count: quiet})
			}
		}
	}
	return events
}

// Success records a successful login and returns what it means: a success
// after the account's failures, and a source that never succeeded for that
// account before. Neither locks the account.
func (a *Auth) Success(cfg *Config, account string, src netip.Addr, now time.Time) []AuthEvent {
	if account == "" {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	var events []AuthEvent
	id := accountIdent(a.key, account)
	if acc := a.accounts[id]; acc != nil && acc.alerted && now.Sub(acc.start) < cfg.AccountWindow {
		events = append(events, AuthEvent{Rule: RuleLoginAfter, Account: account, Source: src, Count: acc.failures})
		delete(a.accounts, id)
	}
	if !cfg.Trusted(src) && !a.isKnown(cfg, account, src, now) {
		events = append(events, AuthEvent{Rule: RuleLoginNewSource, Account: account, Source: src, Count: 1})
	}
	if len(a.known) >= maxKnown {
		for k, at := range a.known {
			if now.Sub(time.Unix(at, 0)) >= cfg.KnownSourceFor {
				delete(a.known, k)
			}
		}
		for k := range a.known {
			if len(a.known) < maxKnown {
				break
			}
			delete(a.known, k)
		}
	}
	a.known[a.knownKey(account, src)] = now.Unix()
	return events
}

// ExpectSecondStep notes that a first login step succeeded on a login the
// operator marked as having a second step.
func (a *Auth) ExpectSecondStep(cfg *Config, account string, src netip.Addr, now time.Time) {
	if cfg.SecondStepWindow <= 0 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.pending) >= maxPending {
		return
	}
	a.pending[identOf(a.key, "step", sourceKey(src).String())] = pendingStep{
		deadline: now.Add(cfg.SecondStepWindow), account: account, source: src,
	}
}

// SecondStep notes that the second step arrived from src.
func (a *Auth) SecondStep(src netip.Addr) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.pending, identOf(a.key, "step", sourceKey(src).String()))
}

// Overdue returns the first steps whose second step did not arrive in time.
func (a *Auth) Overdue(now time.Time) []AuthEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	var events []AuthEvent
	for k, p := range a.pending {
		if !now.Before(p.deadline) {
			events = append(events, AuthEvent{Rule: RuleSecondStep, Account: p.account, Source: p.source, Count: 1})
			delete(a.pending, k)
		}
	}
	return events
}
