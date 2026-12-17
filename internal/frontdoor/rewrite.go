package frontdoor

import (
	"bytes"
	"io"
	"net/textproto"
	"strconv"
	"strings"
	"web-edge-agent/internal/pack"
)

// Headers that describe one connection or one message framing. The re-writer
// never copies them: it writes its own.
var hopHeaders = map[string]bool{
	"connection": true, "keep-alive": true, "proxy-connection": true,
	"proxy-authenticate": true, "proxy-authorization": true, "te": true,
	"trailer": true, "transfer-encoding": true, "upgrade": true,
	"content-length": true, "host": true, "expect": true,
}

// Headers a client may send to claim another source address, host or
// scheme: the ones web servers, proxies and frameworks read (review S-13).
// Names are compared folded by headerKey.
var forwardingHeaders = map[string]bool{
	"forwarded": true, "x-forwarded": true, "forwarded-for": true,
	"x-forwarded-for": true, "x-forwarded-host": true, "x-forwarded-proto": true,
	"x-forwarded-port": true, "x-forwarded-server": true, "x-forwarded-scheme": true,
	"x-forwarded-ssl": true, "x-forwarded-prefix": true, "x-real-ip": true, "x-host": true,
	"x-client-ip": true, "client-ip": true, "x-cluster-client-ip": true, "true-client-ip": true,
	"cf-connecting-ip": true, "fastly-client-ip": true, "x-originating-ip": true,
	"x-remote-ip": true, "x-remote-addr": true, "x-proxyuser-ip": true, "x-real-client-ip": true,
	"front-end-https": true, "x-url-scheme": true, "x-arr-ssl": true, "x-arr-log-id": true,
	"wl-proxy-client-ip": true, "proxy-client-ip": true,
}

// relayHeader reports a header, by headerKey, that a proxy adds to a
// request it passes on: one of forwardingHeaders, or Via. A source that is
// no trusted hop and sends one is a relay, and its requests come from
// others (probation.go).
func relayHeader(key string) bool { return forwardingHeaders[key] || key == "via" }

// pathOverrideHeaders tell IIS URL Rewrite, ASP.NET or a framework (Symfony,
// Zend) to serve another path than the request line names. The front door
// judges the request line, so they are never forwarded (review S-13).
var pathOverrideHeaders = map[string]bool{
	"x-original-url": true, "x-rewrite-url": true,
}

// methodOverrideHeaders name a method a framework serves the request as.
// They are forwarded, and the front door judges the request as that method
// too.
var methodOverrideHeaders = []string{"x-http-method-override", "x-http-method", "x-method-override"}

// headerKey folds a header name the way a CGI-style server names its
// variable: case is ignored and "_" is "-" (X_Forwarded_For and
// X-Forwarded-For are both HTTP_X_FORWARDED_FOR).
func headerKey(name string) string {
	return pack.HeaderKey(name)
}

// methodOverrides returns the methods the request's override headers name.
func methodOverrides(req *Request) []string {
	var out []string
	for _, h := range req.Headers {
		key := headerKey(h.Name)
		for _, name := range methodOverrideHeaders {
			if key == name {
				if v := strings.ToUpper(strings.TrimSpace(h.Value)); v != "" {
					out = append(out, v)
				}
			}
		}
	}
	return out
}

// RewriteOptions are the choices the front door makes for one outbound
// request.
type RewriteOptions struct {
	// ContentLength is the body length the front door computed, or -1 to
	// send the body chunked.
	ContentLength int64
	// ForwardFor, when set, replaces every forwarding header the client
	// sent with one X-Forwarded-For carrying this address (section 6.3).
	ForwardFor string
	// HopScheme is set when the request came from a trusted hop. With
	// ForwardFor, the hop's own X-Forwarded-Proto and X-Forwarded-Port are
	// then kept: a balancer that ends TLS sets them, replacing what the
	// client sent, and the site reads the scheme of the visitor from them.
	// Each is kept only when it is there once and holds a scheme or a
	// port; every other forwarding header is removed as before.
	HopScheme bool
	// Identity asks the web server for an unencoded response, so the
	// front door can read a login page's failure marker.
	Identity bool
	// Readable keeps only the content codings the front door can decode
	// (gzip, deflate, identity) in the client's Accept-Encoding, so a
	// response it must read is not in one it cannot (error-generic).
	Readable bool
}

// AppendRequestHead writes a new HTTP/1.1 request head for req into dst. No
// byte is copied from the wire: the line and every field are built from the
// parsed request, with exactly one framing header that the front door
// computed (section 6.5).
func AppendRequestHead(dst []byte, req *Request, opt RewriteOptions) []byte {
	dst = append(dst, req.Method...)
	dst = append(dst, ' ')
	dst = append(dst, req.Path...)
	if req.HasQuery {
		dst = append(dst, '?')
		dst = append(dst, req.RawQuery...)
	}
	dst = append(dst, " HTTP/1.1\r\nHost: "...)
	dst = append(dst, req.Host...)
	dst = append(dst, "\r\n"...)

	dropped := map[string]bool{}
	for _, t := range headerTokens(req.Values("Connection")) {
		dropped[t] = true
	}
	for _, h := range req.Headers {
		lower := strings.ToLower(h.Name)
		key := headerKey(h.Name)
		if hopHeaders[lower] || dropped[lower] || pathOverrideHeaders[key] {
			continue
		}
		if opt.ForwardFor != "" && forwardingHeaders[key] {
			if !opt.HopScheme || !hopSchemeHeader(req, key, h.Value) {
				continue
			}
		}
		if opt.Identity && lower == "accept-encoding" {
			continue
		}
		value := h.Value
		if opt.Readable && lower == "accept-encoding" {
			if value = readableCodings(value); value == "" {
				continue
			}
		}
		dst = append(dst, textproto.CanonicalMIMEHeaderKey(h.Name)...)
		dst = append(dst, ": "...)
		dst = append(dst, value...)
		dst = append(dst, "\r\n"...)
	}
	if opt.ForwardFor != "" {
		dst = append(dst, "X-Forwarded-For: "...)
		dst = append(dst, opt.ForwardFor...)
		dst = append(dst, "\r\n"...)
	}
	if opt.Identity {
		dst = append(dst, "Accept-Encoding: identity\r\n"...)
	}
	switch {
	case req.WebSocket:
		dst = append(dst, "Connection: Upgrade\r\nUpgrade: websocket\r\n"...)
	case opt.ContentLength < 0:
		dst = append(dst, "Transfer-Encoding: chunked\r\n"...)
	case req.HasBody || opt.ContentLength > 0:
		dst = append(dst, "Content-Length: "...)
		dst = strconv.AppendInt(dst, opt.ContentLength, 10)
		dst = append(dst, "\r\n"...)
	}
	return append(dst, "\r\n"...)
}

// readableCodings is an Accept-Encoding value with only the codings inflate
// reads, each with its parameters; "" when none is left, which asks for an
// unencoded response.
func readableCodings(v string) string {
	var keep []string
	for _, part := range strings.Split(v, ",") {
		name, _, _ := strings.Cut(part, ";")
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "gzip", "x-gzip", "deflate", "identity":
			keep = append(keep, strings.TrimSpace(part))
		}
	}
	return strings.Join(keep, ", ")
}

// appendChunk frames p as one chunk.
func appendChunk(dst, p []byte) []byte {
	dst = strconv.AppendInt(dst, int64(len(p)), 16)
	dst = append(dst, "\r\n"...)
	dst = append(dst, p...)
	return append(dst, "\r\n"...)
}

const lastChunk = "0\r\n\r\n"

// Rewrite reads one whole request from the client side and writes the
// request the web server would receive. It is the re-writer with nothing
// else around it; the server uses the same pieces with the matcher between
// them.
func Rewrite(w io.Writer, req *Request, body io.Reader) error {
	var buf bytes.Buffer
	if body != nil {
		if _, err := io.Copy(&buf, body); err != nil {
			return err
		}
	}
	head := AppendRequestHead(nil, req, RewriteOptions{ContentLength: int64(buf.Len())})
	if _, err := w.Write(head); err != nil {
		return err
	}
	_, err := w.Write(buf.Bytes())
	return err
}

// hopSchemeHeader reports a forwarding header of a trusted hop that is kept:
// X-Forwarded-Proto with a scheme or X-Forwarded-Port with a port, sent
// once.
func hopSchemeHeader(req *Request, key, value string) bool {
	if key != "x-forwarded-proto" && key != "x-forwarded-port" {
		return false
	}
	n := 0
	for _, h := range req.Headers {
		if headerKey(h.Name) == key {
			n++
		}
	}
	if n != 1 {
		return false
	}
	value = strings.TrimSpace(value)
	if key == "x-forwarded-proto" {
		switch strings.ToLower(value) {
		case "http", "https", "ws", "wss":
			return true
		}
		return false
	}
	if value == "" || len(value) > 5 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}
