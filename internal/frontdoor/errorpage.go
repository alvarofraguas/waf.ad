package frontdoor

import (
	"bytes"
	"io"
	"strconv"
	"strings"
	"time"
)

// A web server that shows its detailed error pages only to local requests
// (IIS errorMode DetailedLocalOnly, ASP.NET customErrors RemoteOnly, both
// the defaults) shows them to everyone once the front door is in front of
// it: every request it sees comes from loopback. The page names the internal
// origin, the physical path, the module and handler, the framework version
// and, for an unhandled exception, the stack trace.
//
// The front door holds an error response of the web server, up to
// maxErrorPage, and looks for such a page (section 9). It reports one once
// per kind (RuleErrorDetail), and with the error-generic change armed it
// sends a page of its own with the same status instead. A request made on the
// host itself, to the loopback port, still gets the detailed page.

// maxErrorPage is the largest error response the front door holds to look
// at. A larger one, or one that does not end, is relayed as it comes.
const maxErrorPage = 64 << 10

// Kinds of detail page, the detail of a RuleErrorDetail report.
const (
	detailIIS    = "iis"
	detailASPNET = "aspnet"
)

// errorDetail names the server whose detailed error page body is, or "".
func errorDetail(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	low := bytes.ToLower(body)
	switch {
	case bytes.Contains(low, []byte("detailed error information:")) && bytes.Contains(low, []byte(`id="details-left"`)):
		// IIS: module, notification, handler, error code, requested URL,
		// physical path, logon method.
		return detailIIS
	case bytes.Contains(low, []byte("server error in '")) && bytes.Contains(low, []byte("' application.")):
		// ASP.NET: exception, source, stack trace, framework version.
		return detailASPNET
	}
	return ""
}

// holdsErrorPage reports whether the front door holds the body of resp to
// look at it: an error status, a text body of a size it holds, not a stream
// of events.
func holdsErrorPage(resp *Response) bool {
	ct := strings.ToLower(resp.Get("Content-Type"))
	return resp.Status >= 400 && !resp.NoBody && isText(ct) && !strings.Contains(ct, "event-stream") &&
		resp.ContentLength <= maxErrorPage
}

// holdErrorPage reads body until it ends or holds more than maxErrorPage.
// whole reports that it ended.
func (s *Server) holdErrorPage(cs *connState, body io.Reader) (page []byte, whole bool, err error) {
	for len(page) <= maxErrorPage {
		cs.backend.SetReadDeadline(time.Now().Add(s.opt.BackendTimeout))
		n, rerr := body.Read(cs.buf)
		page = append(page, cs.buf[:n]...)
		if rerr == io.EOF {
			return page, true, nil
		}
		if rerr != nil {
			return page, false, rerr
		}
	}
	return page, false, nil
}

// errorPlain is the held page as text: decoded when the web server
// compressed it, nil when it used an encoding the front door does not read.
func errorPlain(page []byte, encoding string) []byte {
	if encoding == "" || strings.EqualFold(strings.TrimSpace(encoding), "identity") {
		return page
	}
	plain, ok := inflate(page, encoding, maxErrorPage)
	if !ok {
		return nil
	}
	return plain
}

// genericErrorPage is the page error-generic sends: the status and its
// reason, nothing of the web server's. It has no inline script or style, so
// csp-strict does not block any of it.
func genericErrorPage(status int, reason string) []byte {
	line := strconv.Itoa(status)
	if r := plainReason(reason); r != "" {
		line += " " + r
	}
	return []byte("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>" + line +
		"</title></head><body><h1>" + line + "</h1></body></html>\n")
}

// plainReason is the web server's reason phrase when it is plain words, so
// it can go into the page as it is; otherwise "".
func plainReason(reason string) string {
	if len(reason) > 64 {
		return ""
	}
	for _, c := range reason {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == ' ' || c == '-') {
			return ""
		}
	}
	return strings.TrimSpace(reason)
}
