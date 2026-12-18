package frontdoor

import (
	"bufio"
	"errors"
	"io"
	"math"
	"strconv"
	"strings"
)

// Parser limits. They are fixed so a connection's memory is fixed.
const (
	readBufferSize = 16 << 10 // also the longest line
	maxHeaderBytes = 64 << 10
	maxHeaders     = 128
	maxMethod      = 16
	maxTrailer     = 8 << 10
)

// RejectError is a request the front door refuses by its own observation:
// a framing error, a size, or a Host that is not this site (section 6.5).
type RejectError struct {
	Status int
	Reason string
}

func (e *RejectError) Error() string { return "frontdoor: request refused: " + e.Reason }

func refuse(status int, reason string) error { return &RejectError{Status: status, Reason: reason} }

// Header is one header field as parsed.
type Header struct{ Name, Value string }

// Request is the parsed request head. It is the only thing the re-writer
// reads: the client's bytes are never forwarded.
type Request struct {
	Method   string
	Path     string // raw, as sent
	RawQuery string // raw, without the "?"
	HasQuery bool
	Minor    int // HTTP/1.<Minor>
	Host     string
	Headers  []Header
	// ContentLength is the declared length, or -1 for a chunked body.
	ContentLength int64
	Chunked       bool
	// HasBody is true when the client framed a body, even an empty one.
	HasBody   bool
	WebSocket bool
	KeepAlive bool
	Expect100 bool
}

// Get returns the first value of a header, by case-insensitive name.
func (r *Request) Get(name string) string {
	for _, h := range r.Headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

// Values returns every value of a header.
func (r *Request) Values(name string) []string {
	var out []string
	for _, h := range r.Headers {
		if strings.EqualFold(h.Name, name) {
			out = append(out, h.Value)
		}
	}
	return out
}

// Limits are the site values the parser enforces.
type Limits struct {
	Hosts   map[string]bool
	MaxBody int64
}

var tokenTable = func() (t [256]bool) {
	for c := 0; c < 256; c++ {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			t[c] = true
		case strings.IndexByte("!#$%&'*+-.^_`|~", byte(c)) >= 0:
			t[c] = true
		}
	}
	return
}()

func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !tokenTable[s[i]] {
			return false
		}
	}
	return true
}

// validValue reports whether a header value has only bytes that may be
// written back out: tab, printable ASCII, and obs-text.
func validValue(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 0x20 && c != '\t') || c == 0x7f {
			return false
		}
	}
	return true
}

// readLine reads one line. In strict mode the line must end in CRLF. The
// budget is the bytes the caller may still spend.
func readLine(br *bufio.Reader, budget *int, strict bool) (string, error) {
	line, err := br.ReadSlice('\n')
	if err == bufio.ErrBufferFull {
		return "", refuse(431, "line too long")
	}
	if err != nil {
		if err == io.EOF && len(line) > 0 {
			return "", io.ErrUnexpectedEOF
		}
		return "", err
	}
	*budget -= len(line)
	if *budget < 0 {
		return "", refuse(431, "header too large")
	}
	n := len(line) - 1
	if n > 0 && line[n-1] == '\r' {
		n--
	} else if strict {
		return "", refuse(400, "line feed without carriage return")
	}
	return string(line[:n]), nil
}

// hostPort is the port of a Host or authority value hostName accepted, for
// comparing origins: "" when it names none or one of the web's own, 80 and
// 443, otherwise its digits without leading zeros.
func hostPort(v string) string {
	i := strings.LastIndexByte(v, ':')
	if i < 0 || strings.HasSuffix(v, "]") {
		return ""
	}
	switch port := strings.TrimLeft(v[i+1:], "0"); port {
	case "":
		return "0"
	case "80", "443":
		return ""
	default:
		return port
	}
}

// hostName parses a Host value into its lower-case name without the port.
func hostName(v string) (string, bool) {
	v = strings.ToLower(v)
	name, port := v, ""
	if strings.HasPrefix(v, "[") {
		end := strings.IndexByte(v, ']')
		if end < 0 {
			return "", false
		}
		name, port = v[:end+1], v[end+1:]
		if port != "" {
			if port[0] != ':' {
				return "", false
			}
			port = port[1:]
			if port == "" {
				return "", false
			}
		}
		for i := 1; i < len(name)-1; i++ {
			c := name[i]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c == ':' || c == '.') {
				return "", false
			}
		}
		if len(name) < 4 {
			return "", false
		}
	} else {
		if i := strings.LastIndexByte(v, ':'); i >= 0 {
			name, port = v[:i], v[i+1:]
			if port == "" {
				return "", false
			}
		}
		name = strings.TrimSuffix(name, ".")
		if name == "" || len(name) > 253 {
			return "", false
		}
		for i := 0; i < len(name); i++ {
			c := name[i]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c == '-' || c == '.' || c == '_') {
				return "", false
			}
		}
	}
	if len(port) > 5 {
		return "", false
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return "", false
		}
	}
	return name, true
}

// hasBadPercent reports whether s contains a percent sign that is not
// followed by two hex digits.
func hasBadPercent(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		if i+2 >= len(s) {
			return true
		}
		_, ok1 := unhex(s[i+1])
		_, ok2 := unhex(s[i+2])
		if !ok1 || !ok2 {
			return true
		}
		i += 2
	}
	return false
}

// decodesToCRLF reports whether s holds a carriage return or line feed
// as sent, after one decoding, or after two (section 6.5).
func decodesToCRLF(s string) bool {
	if strings.IndexByte(s, '%') < 0 {
		return strings.ContainsAny(s, "\r\n")
	}
	once, _ := percentDecode(nil, []byte(s), false, true)
	twice, _ := percentDecode(nil, once, false, true)
	for _, b := range [][]byte{[]byte(s), once, twice} {
		for _, c := range b {
			if c == '\r' || c == '\n' {
				return true
			}
		}
	}
	return false
}

func headerTokens(values []string) []string {
	var out []string
	for _, v := range values {
		for _, t := range strings.Split(v, ",") {
			if t = strings.TrimSpace(t); t != "" {
				out = append(out, strings.ToLower(t))
			}
		}
	}
	return out
}

func hasToken(values []string, token string) bool {
	for _, t := range headerTokens(values) {
		if t == token {
			return true
		}
	}
	return false
}

// ReadRequest parses one request head. It returns io.EOF when the client
// closed before sending anything, a *RejectError for a request the front
// door refuses, and any other error for a broken connection.
func ReadRequest(br *bufio.Reader, lim Limits) (*Request, error) {
	budget := maxHeaderBytes
	line, err := readLine(br, &budget, true)
	if err != nil {
		return nil, err
	}
	if line == "" { // one empty line before the request line is allowed
		if line, err = readLine(br, &budget, true); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
	}
	parts := strings.Split(line, " ")
	if len(parts) != 3 {
		return nil, refuse(400, "malformed request line")
	}
	req := &Request{Method: parts[0], ContentLength: 0}
	target := parts[1]
	switch parts[2] {
	case "HTTP/1.1":
		req.Minor = 1
	case "HTTP/1.0":
		req.Minor = 0
	default:
		return nil, refuse(505, "unsupported protocol version")
	}
	if !isToken(req.Method) || len(req.Method) > maxMethod {
		return nil, refuse(400, "malformed method")
	}
	if req.Method == "CONNECT" {
		return nil, refuse(405, "CONNECT is not served")
	}
	authority, err := req.setTarget(target)
	if err != nil {
		return nil, err
	}

	for {
		line, err := readLine(br, &budget, true)
		if err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
		if line == "" {
			break
		}
		if len(req.Headers) >= maxHeaders {
			return nil, refuse(431, "too many header fields")
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 || !isToken(line[:colon]) {
			// Covers a folded line, a space before the colon, and a
			// line with no colon.
			return nil, refuse(400, "malformed header field")
		}
		value := strings.Trim(line[colon+1:], " \t")
		if !validValue(value) {
			return nil, refuse(400, "control byte in a header value")
		}
		req.Headers = append(req.Headers, Header{Name: line[:colon], Value: value})
	}
	if err := req.finish(lim, authority); err != nil {
		return nil, err
	}
	return req, nil
}

// setTarget checks the request target and splits it into the path and the
// query. It returns the authority of an absolute target.
func (req *Request) setTarget(target string) (authority string, err error) {
	for i := 0; i < len(target); i++ {
		if c := target[i]; c <= 0x20 || c >= 0x7f || c == '#' {
			return "", refuse(400, "malformed request target")
		}
	}
	switch {
	case strings.HasPrefix(target, "/"):
	case target == "*" && req.Method == "OPTIONS":
	default:
		lower := strings.ToLower(target)
		var rest string
		if strings.HasPrefix(lower, "http://") {
			rest = target[7:]
		} else if strings.HasPrefix(lower, "https://") {
			rest = target[8:]
		} else {
			return "", refuse(400, "malformed request target")
		}
		if i := strings.IndexAny(rest, "/?"); i >= 0 {
			authority, target = rest[:i], rest[i:]
			if target[0] == '?' {
				target = "/" + target
			}
		} else {
			authority, target = rest, "/"
		}
		if authority == "" || strings.Contains(authority, "@") {
			return "", refuse(400, "malformed request target")
		}
	}
	req.Path = target
	if i := strings.IndexByte(target, '?'); i >= 0 {
		req.Path, req.RawQuery, req.HasQuery = target[:i], target[i+1:], true
	}
	return authority, nil
}

// finish runs the checks every request passes once its line and fields are
// known, whichever protocol carried them: framing, Host, and line breaks
// after decoding.
func (req *Request) finish(lim Limits, authority string) error {
	// Framing (section 6.5).
	lengths := req.Values("Content-Length")
	codings := req.Values("Transfer-Encoding")
	if len(lengths) > 1 {
		return refuse(400, "two content lengths")
	}
	if len(lengths) == 1 && len(codings) > 0 {
		return refuse(400, "content length with transfer encoding")
	}
	if len(codings) > 0 {
		if len(codings) != 1 || !strings.EqualFold(codings[0], "chunked") {
			return refuse(400, "transfer encoding is not exactly chunked")
		}
		if req.Minor == 0 {
			return refuse(400, "transfer encoding on HTTP/1.0")
		}
		req.Chunked, req.HasBody, req.ContentLength = true, true, -1
	}
	if len(lengths) == 1 {
		v := lengths[0]
		if v == "" || len(v) > 18 {
			return refuse(400, "malformed content length")
		}
		for i := 0; i < len(v); i++ {
			if v[i] < '0' || v[i] > '9' {
				return refuse(400, "malformed content length")
			}
		}
		n, _ := strconv.ParseInt(v, 10, 64)
		if n > lim.MaxBody {
			return refuse(413, "body over the site maximum")
		}
		req.ContentLength, req.HasBody = n, true
	}

	// Host.
	hosts := req.Values("Host")
	if len(hosts) != 1 {
		return refuse(400, "request must carry exactly one Host")
	}
	name, ok := hostName(hosts[0])
	if !ok {
		return refuse(400, "malformed Host")
	}
	if authority != "" && !strings.EqualFold(authority, hosts[0]) {
		return refuse(400, "request target and Host disagree")
	}
	if !lim.Hosts[name] {
		return refuse(421, "Host is not this site")
	}
	req.Host = strings.ToLower(hosts[0])

	// A percent that is not followed by two hex digits is forwarded as
	// written, but net/http refuses the rewritten request. Reject it.
	if hasBadPercent(req.Path) || hasBadPercent(req.RawQuery) {
		return refuse(400, "malformed percent-encoding in the path or query")
	}

	// Carriage return or line feed after decoding.
	if decodesToCRLF(req.Path) || decodesToCRLF(req.RawQuery) {
		return refuse(400, "line break in the path or query")
	}
	for _, h := range req.Headers {
		if decodesToCRLF(h.Value) {
			return refuse(400, "line break in a header value")
		}
	}

	conn := req.Values("Connection")
	switch {
	case hasToken(conn, "close"):
	case req.Minor == 1:
		req.KeepAlive = true
	default:
		req.KeepAlive = hasToken(conn, "keep-alive")
	}
	if up := req.Values("Upgrade"); len(up) > 0 && hasToken(conn, "upgrade") && hasToken(up, "websocket") {
		if req.Method != "GET" || req.Minor != 1 || req.Chunked || req.ContentLength != 0 {
			return refuse(400, "malformed WebSocket upgrade")
		}
		req.WebSocket = true
	}
	if exp := req.Values("Expect"); len(exp) > 0 {
		if len(exp) != 1 || !strings.EqualFold(exp[0], "100-continue") {
			return refuse(417, "unsupported expectation")
		}
		req.Expect100 = req.Minor == 1
	}
	return nil
}

// bodyReader reads a message body with the framing the parser decided. It
// refuses a chunked body that grows over max.
type bodyReader struct {
	br        *bufio.Reader
	chunked   bool
	strict    bool
	remaining int64 // content length left, or bytes left in this chunk
	max       int64
	total     int64
	done      bool
	untilEOF  bool
}

func newBodyReader(br *bufio.Reader, contentLength int64, chunked bool, max int64) *bodyReader {
	b := &bodyReader{br: br, chunked: chunked, max: max, strict: true}
	if !chunked {
		b.remaining = contentLength
		b.done = contentLength == 0
	}
	return b
}

func (b *bodyReader) Read(p []byte) (int, error) {
	if b.done {
		return 0, io.EOF
	}
	if b.untilEOF {
		return b.br.Read(p)
	}
	if b.chunked && b.remaining == 0 {
		if err := b.nextChunk(); err != nil {
			return 0, err
		}
		if b.done {
			return 0, io.EOF
		}
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.br.Read(p)
	b.remaining -= int64(n)
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	if b.remaining == 0 && err == nil {
		if b.chunked {
			var crlf [2]byte
			if _, err := io.ReadFull(b.br, crlf[:]); err != nil {
				return n, unexpected(err)
			}
			if crlf != [2]byte{'\r', '\n'} {
				return n, refuse(400, "malformed chunk")
			}
		} else {
			b.done = true
		}
	}
	return n, err
}

// ended reports whether the end of the body has arrived: all of it was
// read, or what is left to read is only the last chunk, with no trailer,
// and is here. It reads nothing.
func (b *bodyReader) ended() bool {
	if b.done {
		return true
	}
	if b.untilEOF || !b.chunked || b.remaining != 0 || b.br.Buffered() < len(lastChunk) {
		return false
	}
	next, err := b.br.Peek(len(lastChunk))
	return err == nil && string(next) == lastChunk
}

func unexpected(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

func (b *bodyReader) nextChunk() error {
	budget := 4 << 10
	line, err := readLine(b.br, &budget, b.strict)
	if err != nil {
		return unexpected(err)
	}
	size := line
	if i := strings.IndexByte(line, ';'); i >= 0 {
		size = line[:i]
		if !validValue(line[i:]) {
			return refuse(400, "malformed chunk")
		}
	}
	if size == "" || len(size) > 15 {
		return refuse(400, "malformed chunk size")
	}
	var n int64
	for i := 0; i < len(size); i++ {
		c := size[i]
		switch {
		case c >= '0' && c <= '9':
			n = n<<4 | int64(c-'0')
		case c >= 'a' && c <= 'f':
			n = n<<4 | int64(c-'a'+10)
		case c >= 'A' && c <= 'F':
			n = n<<4 | int64(c-'A'+10)
		default:
			return refuse(400, "malformed chunk size")
		}
	}
	if n == 0 {
		budget = maxTrailer
		for {
			line, err := readLine(b.br, &budget, b.strict)
			if err != nil {
				return unexpected(err)
			}
			if line == "" {
				break
			}
		}
		b.done = true
		return nil
	}
	if b.total += n; b.total > b.max {
		return refuse(413, "body over the site maximum")
	}
	b.remaining = n
	return nil
}

// Response is the parsed head of the web server's response.
type Response struct {
	Status  int
	Reason  string
	Headers []Header
	// ContentLength is the body length, or -1 when it is chunked or runs
	// until the web server closes.
	ContentLength int64
	Chunked       bool
	NoBody        bool
	// Close is true when the web server connection cannot be used again.
	Close bool
}

// Get returns the first value of a response header.
func (r *Response) Get(name string) string {
	for _, h := range r.Headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

// Values returns every value of a response header.
func (r *Response) Values(name string) []string {
	var out []string
	for _, h := range r.Headers {
		if strings.EqualFold(h.Name, name) {
			out = append(out, h.Value)
		}
	}
	return out
}

var errBadResponse = errors.New("frontdoor: malformed response from the web server")

// ReadResponse parses the web server's response head for a request with the
// given method. The front door writes a new response to the client from it.
func ReadResponse(br *bufio.Reader, method string) (*Response, error) {
	budget := maxHeaderBytes
	line, err := readLine(br, &budget, false)
	if err != nil {
		if _, ok := err.(*RejectError); ok {
			return nil, errBadResponse
		}
		return nil, err
	}
	if len(line) < 12 || !strings.HasPrefix(line, "HTTP/1.") || line[8] != ' ' {
		return nil, errBadResponse
	}
	status, err := strconv.Atoi(line[9:12])
	if err != nil || status < 100 || status > 999 || (len(line) > 12 && line[12] != ' ') {
		return nil, errBadResponse
	}
	resp := &Response{Status: status, ContentLength: -1}
	if len(line) > 13 {
		resp.Reason = line[13:]
	}
	if !validValue(resp.Reason) {
		return nil, errBadResponse
	}
	minor := line[7]
	for {
		line, err := readLine(br, &budget, false)
		if err != nil {
			if _, ok := err.(*RejectError); ok || err == io.EOF {
				return nil, errBadResponse
			}
			return nil, err
		}
		if line == "" {
			break
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 || !isToken(line[:colon]) || len(resp.Headers) >= maxHeaders {
			return nil, errBadResponse
		}
		value := strings.Trim(line[colon+1:], " \t")
		if !validValue(value) {
			return nil, errBadResponse
		}
		resp.Headers = append(resp.Headers, Header{Name: line[:colon], Value: value})
	}
	conn := resp.Values("Connection")
	resp.Close = minor != '1' && !hasToken(conn, "keep-alive") || hasToken(conn, "close")
	switch {
	case method == "HEAD" || status < 200 || status == 204 || status == 304:
		resp.NoBody = true
		resp.ContentLength = 0
	case len(resp.Values("Transfer-Encoding")) > 0:
		codings := headerTokens(resp.Values("Transfer-Encoding"))
		if len(codings) == 0 || codings[len(codings)-1] != "chunked" || len(codings) > 1 {
			return nil, errBadResponse
		}
		resp.Chunked = true
	default:
		lengths := resp.Values("Content-Length")
		if len(lengths) == 0 {
			resp.Close = true // body runs until the web server closes
			break
		}
		for _, v := range lengths {
			if v != lengths[0] {
				return nil, errBadResponse
			}
		}
		n, err := strconv.ParseUint(lengths[0], 10, 63)
		if err != nil {
			return nil, errBadResponse
		}
		resp.ContentLength = int64(n)
	}
	return resp, nil
}

// responseBody returns the reader for a response body.
func responseBody(br *bufio.Reader, resp *Response) *bodyReader {
	if resp.NoBody {
		return &bodyReader{done: true}
	}
	if resp.Chunked {
		b := newBodyReader(br, -1, true, math.MaxInt64)
		b.strict = false
		return b
	}
	if resp.ContentLength >= 0 {
		return newBodyReader(br, resp.ContentLength, false, math.MaxInt64)
	}
	return &bodyReader{br: br, untilEOF: true}
}
