package frontdoor

import "errors"

// HPACK (RFC 7541) for the HTTP/2 side of the front door. The decoder is the
// only part that reads outside bytes. Its memory is fixed: the dynamic table
// never grows over the size the front door advertised, and a decoded field
// is handed to the caller, which keeps its own count.

// hpackTableSize is the dynamic table size the front door allows a client.
// It is the protocol default, so no setting has to be acknowledged first.
const hpackTableSize = 4096

var errHpack = errors.New("frontdoor: malformed header block")

type hpackDecoder struct {
	dyn   []Header // oldest first
	size  int      // RFC 7541 section 4.1: name + value + 32 per entry
	max   int      // the table size in force
	limit int      // the largest size the client may choose
}

func newHpackDecoder(limit int) *hpackDecoder { return &hpackDecoder{max: limit, limit: limit} }

// hpackInt reads an integer with an n-bit prefix (RFC 7541 section 5.1).
func hpackInt(p []byte, prefix uint) (v uint64, rest []byte, ok bool) {
	if len(p) == 0 {
		return 0, nil, false
	}
	mask := uint64(1)<<prefix - 1
	v = uint64(p[0]) & mask
	p = p[1:]
	if v < mask {
		return v, p, true
	}
	for shift := uint(0); ; shift += 7 {
		if len(p) == 0 || shift > 28 {
			return 0, nil, false
		}
		b := p[0]
		p = p[1:]
		v += uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			return v, p, true
		}
	}
}

type huffNode struct {
	child [2]uint16 // 0 is no child: the root is never one
	sym   int16     // -1 inside the tree
}

var huffTree = func() []huffNode {
	t := []huffNode{{sym: -1}}
	for sym, code := range hpackHuffCodes {
		n := 0
		for i := int(hpackHuffLen[sym]) - 1; i >= 0; i-- {
			b := code >> uint(i) & 1
			if t[n].child[b] == 0 {
				t = append(t, huffNode{sym: -1})
				t[n].child[b] = uint16(len(t) - 1)
			}
			n = int(t[n].child[b])
		}
		t[n].sym = int16(sym)
	}
	return t
}()

// huffDecode decodes a Huffman string. The end-of-string symbol inside the
// string, padding of a byte or more, and padding that is not all ones are
// errors (RFC 7541 section 5.2).
func huffDecode(p []byte) (string, bool) {
	out := make([]byte, 0, len(p)*8/5+1) // the shortest code is 5 bits
	n, depth, ones := 0, 0, true
	for _, c := range p {
		for i := 7; i >= 0; i-- {
			b := c >> uint(i) & 1
			n = int(huffTree[n].child[b])
			if n == 0 {
				return "", false
			}
			depth++
			ones = ones && b == 1
			if s := huffTree[n].sym; s >= 0 {
				out = append(out, byte(s))
				n, depth, ones = 0, 0, true
			}
		}
	}
	if depth > 7 || !ones {
		return "", false
	}
	return string(out), true
}

func hpackString(p []byte) (s string, rest []byte, ok bool) {
	if len(p) == 0 {
		return "", nil, false
	}
	huff := p[0]&0x80 != 0
	n, p, ok := hpackInt(p, 7)
	if !ok || n > uint64(len(p)) {
		return "", nil, false
	}
	raw, rest := p[:n], p[n:]
	if !huff {
		return string(raw), rest, true
	}
	s, ok = huffDecode(raw)
	return s, rest, ok
}

func (d *hpackDecoder) at(i uint64) (Header, bool) {
	if i == 0 {
		return Header{}, false
	}
	if i <= uint64(len(hpackStatic)) {
		return hpackStatic[i-1], true
	}
	i -= uint64(len(hpackStatic))
	if i > uint64(len(d.dyn)) {
		return Header{}, false
	}
	return d.dyn[len(d.dyn)-int(i)], true
}

func (d *hpackDecoder) evict() {
	i := 0
	for d.size > d.max && i < len(d.dyn) {
		d.size -= len(d.dyn[i].Name) + len(d.dyn[i].Value) + 32
		i++
	}
	if i > 0 {
		n := copy(d.dyn, d.dyn[i:])
		clear(d.dyn[n:])
		d.dyn = d.dyn[:n]
	}
}

func (d *hpackDecoder) add(h Header) {
	d.dyn = append(d.dyn, h)
	d.size += len(h.Name) + len(h.Value) + 32
	d.evict() // an entry larger than the table empties it
}

func (d *hpackDecoder) literal(p []byte, prefix uint) (h Header, rest []byte, ok bool) {
	i, p, ok := hpackInt(p, prefix)
	if !ok {
		return h, nil, false
	}
	if i != 0 {
		named, found := d.at(i)
		if !found {
			return h, nil, false
		}
		h.Name = named.Name
	} else if h.Name, p, ok = hpackString(p); !ok {
		return h, nil, false
	}
	h.Value, p, ok = hpackString(p)
	return h, p, ok
}

// decode reads one whole header block and calls emit for each field. The
// block is always read to its end, so the table stays what the client's is;
// an error is a compression error and ends the connection.
func (d *hpackDecoder) decode(p []byte, emit func(name, value string)) error {
	fields := false
	for len(p) > 0 {
		b := p[0]
		var h Header
		var ok bool
		switch {
		case b&0x80 != 0: // indexed field
			var i uint64
			if i, p, ok = hpackInt(p, 7); ok {
				h, ok = d.at(i)
			}
		case b&0xc0 == 0x40: // literal, added to the table
			if h, p, ok = d.literal(p, 6); ok {
				d.add(h)
			}
		case b&0xe0 == 0x20: // table size update: only before the first field
			var n uint64
			n, p, ok = hpackInt(p, 5)
			if !ok || fields || n > uint64(d.limit) {
				return errHpack
			}
			d.max = int(n)
			d.evict()
			continue
		default: // literal, not added
			h, p, ok = d.literal(p, 4)
		}
		if !ok {
			return errHpack
		}
		fields = true
		emit(h.Name, h.Value)
	}
	return nil
}

// The front door writes its own header blocks with literal fields only: no
// table entry of the client's is ever added, and nothing is Huffman coded.

func appendHpackInt(dst []byte, prefix uint, first byte, v uint64) []byte {
	mask := uint64(1)<<prefix - 1
	if v < mask {
		return append(dst, first|byte(v))
	}
	dst = append(dst, first|byte(mask))
	for v -= mask; v >= 0x80; v >>= 7 {
		dst = append(dst, byte(v)|0x80)
	}
	return append(dst, byte(v))
}

func appendHpackString(dst []byte, s string) []byte {
	dst = appendHpackInt(dst, 7, 0, uint64(len(s)))
	return append(dst, s...)
}

// appendHpackField writes one field as a literal that is not indexed.
func appendHpackField(dst []byte, name, value string) []byte {
	dst = append(dst, 0)
	dst = appendHpackString(dst, name)
	return appendHpackString(dst, value)
}
