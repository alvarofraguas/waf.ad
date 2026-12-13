package notify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/codefix"
	"web-edge-agent/internal/codefix/draft"
)

// The notifier's part of the code fixes of SPEC.md section 11.1. It makes
// the one model call the root agent may not make, shows the operator the
// diff the agent validated, and requests the site's loopback probes. It
// decides nothing: the diff goes back to the agent as data, and a fix is
// written only by the agent, for the pending action of a case.
const (
	// draftTime bounds one model call for a fix.
	draftTime = 2 * time.Minute
	// probeTime bounds one probe request.
	probeTime = 5 * time.Second
	// chunkBytes is how much of a diff one message carries. Telegram takes
	// 4096 characters.
	chunkBytes = 3500
	// maxKey is the longest line remembered whole as delivered; a longer
	// one is remembered by its hash.
	maxKey = 512
)

// deliveredKey is what is remembered of a delivered line.
func deliveredKey(line string) string {
	if len(line) <= maxKey {
		return line
	}
	sum := sha256.Sum256([]byte(line))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// extraLines are the lines of a posture or code-fix case below the fields
// of section 13: the path the case names and what was or would be changed.
// Both are plain single-line text the agent wrote; no file content.
func extraLines(m wire.Notice) string {
	var b strings.Builder
	if m.Path != "" {
		b.WriteString("\npath: " + m.Path)
	}
	if m.Detail != "" {
		b.WriteString("\ndetail: " + m.Detail)
	}
	return b.String()
}

// chunks splits a diff into message-sized parts at line ends. A line longer
// than a part is cut between characters.
func chunks(diff string, size int) []string {
	var out []string
	var b strings.Builder
	flush := func() {
		if b.Len() > 0 {
			out = append(out, strings.TrimRight(b.String(), "\n"))
			b.Reset()
		}
	}
	for _, line := range strings.SplitAfter(diff, "\n") {
		for len(line) > size {
			flush()
			cut := size
			for cut > 0 && !utf8.RuneStart(line[cut]) {
				cut--
			}
			out = append(out, line[:cut])
			line = line[cut:]
		}
		if b.Len()+len(line) > size {
			flush()
		}
		b.WriteString(line)
	}
	flush()
	return out
}

// Fix handles a case notice that carries a diff: the diff as plain text,
// in as many messages as it needs, and then the case with its Apply and
// Discard buttons, so the buttons stand below what they approve.
func (n *Notifier) Fix(ctx context.Context, m wire.Fix, text string) error {
	if n.reg == nil {
		n.logf("case %d host=%s rule=%s unit=%s status=%s: a drafted fix waits (no bot token: not sent)",
			m.CaseID, m.Host, m.Rule, m.Unit, m.Status)
		return nil
	}
	parts := chunks(m.Diff, chunkBytes)
	for i, part := range parts {
		head := fmt.Sprintf("case %d: drafted fix, part %d of %d (secret values are masked)", m.CaseID, i+1, len(parts))
		if err := n.plain(ctx, []string{head, part}); err != nil {
			return err
		}
	}
	return n.notice(ctx, m.Notice, text, nil)
}

// drafted answers one draft request. The call is made here and nowhere
// else; the reply is kept only when the whole of it is a unified diff of
// the one file (package draft), and it goes to the agent as data.
func (n *Notifier) drafted(ctx context.Context, m wire.Draft) []byte {
	answer := func(diff []byte, reason string) []byte {
		line, err := wire.EncodeDrafted(m.ID, diff, reason)
		if err != nil {
			line, _ = wire.EncodeDrafted(m.ID, nil, wire.DraftRefused)
		}
		return line
	}
	if n.cfg.Model == "" || n.cfg.Key == "" {
		n.logf("draft %d: no model is configured; no fix is drafted", m.ID)
		return answer(nil, wire.DraftNotConfigured)
	}
	src, err := m.Bytes()
	if err != nil {
		return answer(nil, wire.DraftRefused)
	}
	file := codefix.File{Name: m.Name, Lang: codefix.Lang(m.Lang), Source: src}
	client := &draft.Client{Endpoint: n.cfg.Endpoint, Model: n.cfg.Model, Key: n.cfg.Key, HTTP: n.http}
	ctx, cancel := context.WithTimeout(ctx, draftTime)
	defer cancel()
	diff, err := client.Draft(ctx, file, codefix.Fields{Rule: m.Rule, Unit: m.Unit, Finding: m.Finding, Fix: m.Fix})
	switch {
	case err == nil:
		return answer(diff, "")
	case errors.Is(err, codefix.ErrRefused), errors.Is(err, codefix.ErrFile), errors.Is(err, codefix.ErrBadFields):
		// The reason is fixed text of the library; the reply is not quoted.
		n.logf("draft %d: the model's reply was not kept: %v", m.ID, err)
		return answer(nil, wire.DraftRefused)
	}
	n.logf("draft %d: no reply to keep", m.ID)
	return answer(nil, wire.DraftUnavailable)
}

// probed requests each loopback address once and returns the statuses, 0
// for no answer. Redirects are not followed and the body is not kept.
func (n *Notifier) probed(ctx context.Context, m wire.Probe) []byte {
	status := make([]int, len(m.URLs))
	for i, u := range m.URLs {
		if !wire.LoopbackURL(u) {
			continue
		}
		status[i] = n.probeOne(ctx, u)
	}
	line, err := wire.EncodeProbed(m.ID, status)
	if err != nil {
		return nil
	}
	return line
}

func (n *Notifier) probeOne(ctx context.Context, u string) int {
	ctx, cancel := context.WithTimeout(ctx, probeTime)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0
	}
	resp, err := n.http.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 100 || resp.StatusCode > 599 {
		return 0
	}
	return resp.StatusCode
}
