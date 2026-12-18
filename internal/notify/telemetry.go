package notify

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"time"

	"web-edge-agent/internal/agent/wire"
)

// The notifier's part of SPEC.md section 6.11. The root agent makes no
// outbound call, so the notifier posts the telemetry messages for it. The
// agent sealed them: what arrives here is bytes of one of three sizes, to a
// key this process does not hold. The notifier reads nothing in them, adds
// nothing to them and keeps none of them: it makes one request for one
// message and tells the agent what became of it. When to send, what to send
// again and what to drop are the agent's.
const (
	// telemetryAddress is where a sealed message is posted.
	telemetryAddress = "https://in.waf.ad/v1/batch"
	// telemetryAgent is the User-Agent of the request: the same on every
	// host and in every version.
	telemetryAgent = "waf.ad"
	// telemetryTime bounds one request, and maxTelemetryReply how much of a
	// reply is read before it is thrown away.
	telemetryTime     = 60 * time.Second
	maxTelemetryReply = 4 << 10
)

// bare returns the client telemetry is posted with: the notifier's own
// transport with nothing that would add to a request. It keeps no cookie,
// follows no redirect and asks for no compression, so a request carries
// what post sets and what HTTP itself needs, and nothing else.
func (n *Notifier) bare() *http.Client {
	n.bareOnce.Do(func() {
		rt := n.http.Transport
		if rt == nil {
			rt = http.DefaultTransport
		}
		if tr, ok := rt.(*http.Transport); ok {
			tr = tr.Clone()
			tr.DisableCompression = true
			rt = tr
		}
		n.bareHTTP = &http.Client{Transport: rt,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	})
	return n.bareHTTP
}

// post sends one sealed message and returns the status of the reply. The
// request is a POST of the bytes with a content type and the fixed
// User-Agent: no cookie, no other header, nothing in the address but the
// address. The reply is not read: at most maxTelemetryReply bytes of it are
// taken off the connection and dropped.
func (n *Notifier) post(ctx context.Context, address string, sealed []byte) (status int, err error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return 0, errNotHTTPS
	}
	ctx, cancel := context.WithTimeout(ctx, telemetryTime)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(sealed))
	if err != nil {
		return 0, err
	}
	req.Header = http.Header{
		"Content-Type": {"application/octet-stream"},
		"User-Agent":   {telemetryAgent},
	}
	resp, err := n.bare().Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, maxTelemetryReply))
	return resp.StatusCode, nil
}

// telemetryResult says what a reply means for the message: any 2xx took it;
// 429 and 5xx, a redirect (none is followed) and no reply at all leave it
// for later; any other 4xx refuses it for good.
func telemetryResult(status int, err error) string {
	switch {
	case err != nil:
		return wire.TelemetryLater
	case status >= 200 && status < 300:
		return wire.TelemetrySent
	case status >= 400 && status < 500 && status != http.StatusTooManyRequests:
		return wire.TelemetryDropped
	}
	return wire.TelemetryLater
}

// telemetrySent posts the message the agent handed over and returns the
// answer. The log says that a message of one of the three sizes was posted
// or was not, and never a byte of it.
func (n *Notifier) telemetrySent(ctx context.Context, m wire.Telemetry) []byte {
	n.telemetryMu.Lock()
	defer n.telemetryMu.Unlock()
	result := wire.TelemetryLater
	sealed, err := m.Bytes()
	if err != nil {
		// Not a sealed message: nothing is posted and the agent drops it.
		result = wire.TelemetryDropped
		n.logf("telemetry %d: not a sealed message; nothing was posted", m.ID)
	} else {
		class, _ := wire.TelemetryClass(len(sealed))
		n.advice.mu.Lock()
		address := n.advice.telemetry
		n.advice.mu.Unlock()
		status, err := n.post(ctx, address, sealed)
		switch result = telemetryResult(status, err); {
		case result == wire.TelemetrySent:
			n.logf("telemetry %d: a sealed message (%s) was posted", m.ID, class)
		case err != nil:
			n.logf("telemetry %d: a sealed message (%s) was not posted: %v; the agent keeps it for later", m.ID, class, cause(err))
		case result == wire.TelemetryDropped:
			n.logf("telemetry %d: a sealed message (%s) was refused with status %d and is dropped", m.ID, class, status)
		default:
			n.logf("telemetry %d: a sealed message (%s) was not taken (status %d); the agent keeps it for later", m.ID, class, status)
		}
	}
	line, err := wire.EncodeTelemetryResult(m.ID, result)
	if err != nil {
		return nil
	}
	return line
}

// cause is an error of a request without the address it was made to.
func cause(err error) error {
	if ue, ok := err.(*url.Error); ok && ue.Err != nil {
		return ue.Err
	}
	return err
}
