//go:build !unix && !windows

package agent

import (
	"context"

	"web-edge-agent/cmd/frontdoor/operator"
)

// hostUnblock is nil: there is no operator entry here and the button is
// not offered.
var hostUnblock func(context.Context, Site, string) error

// hostRefuse is nil: a block_ip has no front-door part here.
var hostRefuse func(context.Context, Site, string, bool) error

// hostEdgeFix is nil: there is no front door entry here.
var hostEdgeFix func(context.Context, Site, operator.Verb, string, string, string) error

// hostMissPath is nil for the same reason.
var hostMissPath func(context.Context, Site, string, string) error
