package notify

import (
	"context"
	"time"

	"web-edge-agent/internal/agent/wire"
)

// rulesAddress is where the project publishes its signed rules update
// (SPEC.md section 11.6). The notifier reads the file and hands it to the
// agent as it is: the agent checks the signature and the content.
const rulesAddress = "https://raw.githubusercontent.com/alvarofraguas/waf.ad/main/packs/rules/core.rules"

// rulesAutoAddress is where the automated rules update is published: the
// patterns added between two releases, signed with the automation key.
const rulesAutoAddress = "https://raw.githubusercontent.com/alvarofraguas/waf.ad/main/packs/rules/auto.rules"

// rulesTime bounds the download.
const rulesTime = 60 * time.Second

// rulesGot answers the agent's question with the published file, or with
// nothing when it could not be read. The log names the address and never
// quotes a reply.
func (n *Notifier) rulesGot(ctx context.Context, m wire.RulesGet) []byte {
	n.advice.mu.Lock()
	address, what := n.advice.rules, "rules update"
	if m.Auto {
		address, what = n.advice.rulesAuto, "automated rules update"
	}
	n.advice.mu.Unlock()
	data, err := n.fetch(ctx, address, wire.MaxRules, rulesTime)
	if err != nil {
		n.logf("rulesget %d: the published %s was not read: %v", m.ID, what, err)
		data = nil
	}
	line, err := wire.EncodeRulesGot(m.ID, data)
	if err != nil {
		if line, err = wire.EncodeRulesGot(m.ID, nil); err != nil {
			return nil
		}
	}
	return line
}
