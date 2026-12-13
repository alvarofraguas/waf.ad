package frontdoor

import (
	"bytes"
	"encoding/pem"
)

// Two rules judge a response that carries a private key, of any content
// type.
//
// RuleSiteKey: a piece of the site's own TLS key, in the form it has on disk
// or as the bytes that form encodes. No page of a site sends this, so the
// default is reject: the response is cut before the part that holds the key
// is sent.
//
// RulePrivateKey: a PEM private key block with key material after its first
// line, whoever's key it is. A site may hand a user a key it made for them,
// so the default is alert_only and a pack arms reject.
const (
	RuleSiteKey    = "response.site-key"
	RulePrivateKey = "response.private-key"
)

// An encoded (gzip, deflate) response is decoded from its start each time a
// part of it arrives, so the part is looked at before it is sent and nothing
// is held back. keyHeldMax is how much of the encoded body is looked at,
// keyPlainMax what one decode may produce, and keyWorkMax what all the
// decodes of one response may produce: the work a response can cost is
// bounded whatever the web server sends. Past a bound the rest of an encoded
// response is relayed unread.
const (
	keyHeldMax  = 64 << 10
	keyPlainMax = 1 << 20
	keyWorkMax  = 4 << 20
)

// keyRun is how many base64 characters must follow the first line of a PEM
// private key block. A page or a script that only names the line (a parser,
// a form's placeholder) has no such run after it.
const keyRun = 40

// keyPiece is the size of the pieces of the site's key the front door looks
// for: one full line of its PEM form, and this many bytes of what the lines
// encode.
const keyPiece = 32

// pemMarkers end the first line of every PEM private key block: PKCS#8
// ("BEGIN PRIVATE KEY"), PKCS#1 and SEC1 ("BEGIN RSA PRIVATE KEY", "EC",
// "DSA"), "ENCRYPTED PRIVATE KEY", "OPENSSH PRIVATE KEY", and a PGP block.
var pemMarkers = [][]byte{
	[]byte(" PRIVATE KEY-----"),
	[]byte(" PRIVATE KEY BLOCK-----"),
}

var pemAutomaton = newAutomaton(pemMarkers)

// pemNeedle is in every marker, and maxMarker is the longest of them: a
// window without the needle is passed over at the speed of a byte search.
var pemNeedle = []byte(" PRIVATE KEY")

const maxMarker = 23

// siteKeyPatterns returns the pieces of a key file the front door looks for
// in a response: each full line of base64 of every private key block in it,
// and each keyPiece bytes of what those blocks encode. A response that
// carries the file, or a range of it, carries at least one piece.
func siteKeyPatterns(file []byte) [][]byte {
	var out [][]byte
	rest := file
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if !bytes.HasSuffix([]byte(block.Type), []byte("PRIVATE KEY")) {
			continue
		}
		for i := 0; i+keyPiece <= len(block.Bytes); i += keyPiece {
			out = append(out, block.Bytes[i:i+keyPiece])
		}
	}
	for _, line := range bytes.Split(file, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) >= keyRun && isBase64Run(line) {
			out = append(out, line)
		}
	}
	return out
}

// keyPieces finds the pieces of one key in a body. A response of any size is
// read for them, so the read must cost little: it looks at one position in
// every keyStep. A piece is longer than two steps, so two of those positions
// fall inside it, and the first is less than a step from its start. The four
// bytes at each of a piece's first keyStep offsets are in a table; a position
// whose four bytes are in the table is checked against the piece.
type keyPieces struct {
	bits    [1 << 10]uint64 // one bit for each hash of a table entry
	at      map[uint32][]keyGram
	longest int
}

type keyGram struct {
	piece  []byte
	offset int
}

const keyStep = 16

func gramOf(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

func gramHash(g uint32) uint32 { return (g * 2654435761) >> 16 }

// newKeyPieces returns nil for no pieces. A piece shorter than two steps and
// a table entry is left out; siteKeyPatterns makes none.
func newKeyPieces(pieces [][]byte) *keyPieces {
	k := &keyPieces{at: map[uint32][]keyGram{}}
	for _, p := range pieces {
		if len(p) < 2*keyStep {
			continue
		}
		for o := 0; o < keyStep && o+4 <= len(p); o++ {
			g := gramOf(p[o:])
			h := gramHash(g)
			k.bits[h>>6] |= 1 << (h & 63)
			k.at[g] = append(k.at[g], keyGram{p, o})
		}
		if len(p) > k.longest {
			k.longest = len(p)
		}
	}
	if k.longest == 0 {
		return nil
	}
	return k
}

// in reports whether b holds a piece.
func (k *keyPieces) in(b []byte) bool {
	for i := 0; i+4 <= len(b); i += keyStep {
		g := gramOf(b[i:])
		h := gramHash(g)
		if k.bits[h>>6]&(1<<(h&63)) == 0 {
			continue
		}
		for _, e := range k.at[g] {
			start := i - e.offset
			if start >= 0 && start+len(e.piece) <= len(b) && bytes.Equal(b[start:start+len(e.piece)], e.piece) {
				return true
			}
		}
	}
	return false
}

func isBase64Run(b []byte) bool {
	for _, c := range b {
		if !isBase64(c) {
			return false
		}
	}
	return true
}

func isBase64(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '='
}

// keyScanner reads a response body in the windows it is relayed in and
// reports the first private key it carries. Its state carries over windows,
// so a key split across two is still found.
type keyScanner struct {
	site     *keyPieces
	carry    []byte // the end of the last window, for a piece split in two
	pemState int32
	// after is the state after a PEM first line: 0 not after one, 1 in the
	// line break, 2 in the run of base64. run counts the base64 characters.
	after int
	skip  int
	run   int
}

// scan reads one window and returns the rule of the first key found in it,
// or "".
func (k *keyScanner) scan(window []byte) (rule string) {
	if k.site != nil {
		if len(k.carry) > 0 {
			head := window
			if len(head) > k.site.longest {
				head = head[:k.site.longest]
			}
			if k.site.in(append(k.carry, head...)) {
				return RuleSiteKey
			}
		}
		if k.site.in(window) {
			return RuleSiteKey
		}
		// Keep the last longest-1 bytes seen.
		keep := k.site.longest - 1
		if len(window) >= keep {
			k.carry = append(k.carry[:0], window[len(window)-keep:]...)
		} else {
			k.carry = append(k.carry, window...)
			if len(k.carry) > keep {
				k.carry = append(k.carry[:0], k.carry[len(k.carry)-keep:]...)
			}
		}
	}
	if k.after == 0 && k.pemState == 0 && !bytes.Contains(window, pemNeedle) {
		// No marker ends in this window. One may begin at its end.
		tail := window
		if len(tail) > maxMarker {
			tail = tail[len(tail)-maxMarker:]
		}
		k.pemState = pemAutomaton.scan(0, tail, func(int32) {})
		return ""
	}
	var one [1]byte
	for _, c := range window {
		switch k.after {
		case 1:
			// The line break: CR, LF, a space, or the two characters a JSON
			// or a script string writes for them.
			if c == '\r' || c == '\n' || c == ' ' || c == '\t' || c == '\\' || (k.skip > 0 && (c == 'n' || c == 'r')) {
				k.skip++
				if k.skip > 8 {
					k.after = 0
				}
				break
			}
			if k.skip == 0 || !isBase64(c) {
				k.after = 0
				break
			}
			k.after, k.run = 2, 0
			fallthrough
		case 2:
			if !isBase64(c) {
				// A PEM line is 64 characters; a shorter run is not a key.
				k.after = 0
				break
			}
			k.run++
			if k.run >= keyRun {
				k.after = 0
				return RulePrivateKey
			}
		}
		one[0] = c
		k.pemState = pemAutomaton.scan(k.pemState, one[:], func(int32) {
			k.after, k.skip, k.run = 1, 0, 0
		})
	}
	return ""
}

// keyIn returns the rule of the private key in plain, a whole body or the
// start of one, or "".
func keyIn(site *keyPieces, plain []byte) string {
	k := keyScanner{site: site}
	return k.scan(plain)
}

// keyCoding reports a content coding the front door decodes to look for a
// key: the ones inflate reads.
func keyCoding(encoding string) bool {
	switch lowerTrim(encoding) {
	case "gzip", "x-gzip", "deflate":
		return true
	}
	return false
}

func lowerTrim(s string) string {
	b := bytes.ToLower(bytes.TrimSpace([]byte(s)))
	return string(b)
}
