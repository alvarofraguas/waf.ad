package notify

import (
	"context"
	"time"

	"web-edge-agent/internal/agent/wire"
)

// The project publishes its signed rules update (SPEC.md section 11.6) at
// two addresses that serve the same file. The notifier asks the project's
// own name first and the repository when that fails or answers anything but
// 200. It reads the file and hands it to the agent as it is: the agent
// checks the signature and the content, so where the file came from adds no
// trust and takes none away. The request is a plain GET: it carries nothing
// of the host, to either address.
const (
	rulesOwnAddress = "https://in.waf.ad/v1/rules"
	rulesAddress    = "https://raw.githubusercontent.com/alvarofraguas/waf.ad/main/packs/rules/core.rules"
)

// The automated rules update, the patterns added between two releases and
// signed with the automation key, is read from the project's own server and
// from nowhere else: there is no second address. The address is public and
// serves the same file to every request, so anybody can read the file a
// host takes. The request is a plain GET that carries nothing of the host,
// and the agent takes the file only by its signature and its number, as it
// does the release-key update.
const rulesAutoAddress = "https://in.waf.ad/v1/rules-auto"

// rulesTime bounds the download from one address.
const rulesTime = 60 * time.Second

// fetchFirst downloads from the first of the addresses that answers 200
// with a body within max, and says which it was. It is the one place a
// published file of the project is read from its addresses.
func (n *Notifier) fetchFirst(ctx context.Context, addresses []string, max int64, limit time.Duration) (data []byte, from int, err error) {
	for i, address := range addresses {
		if address == "" {
			continue
		}
		if data, err = n.fetch(ctx, address, max, limit); err == nil {
			return data, i, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	if err == nil {
		err = errNotHTTPS
	}
	return nil, -1, err
}

// rulesGot answers the agent's question with the published file, or with
// nothing when it could not be read: the rules update at either of its two
// addresses, the automated update at the project's own address. The log
// never quotes a reply.
func (n *Notifier) rulesGot(ctx context.Context, m wire.RulesGet) []byte {
	n.advice.mu.Lock()
	addresses, what, where := []string{n.advice.rulesOwn, n.advice.rules}, "rules update", "at either address"
	if m.Auto {
		addresses, what, where = []string{n.advice.rulesAuto}, "automated rules update", "from the project's address"
	}
	n.advice.mu.Unlock()
	data, from, err := n.fetchFirst(ctx, addresses, wire.MaxRules, rulesTime)
	switch {
	case err != nil:
		n.logf("rulesget %d: the published %s was not read %s: %v", m.ID, what, where, cause(err))
		data = nil
	case from > 0:
		n.logf("rulesget %d: the published %s was read from the repository; the project's own address did not give it", m.ID, what)
	}
	line, err := wire.EncodeRulesGot(m.ID, data)
	if err != nil {
		if line, err = wire.EncodeRulesGot(m.ID, nil); err != nil {
			return nil
		}
	}
	return line
}
