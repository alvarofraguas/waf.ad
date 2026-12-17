package frontdoor

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// The shape of a field name, judged without a pattern. A browser sends the
// name of a form control as the page wrote it, and no page names a control
// with white space at an end or with a control byte. Web servers do not
// agree on such a name: one drops the space, one turns it into another
// character, one ends the name at a NUL, one takes it as written. A request
// that carries one is read differently by the front door and by the page
// behind it, so the name is its own rule:
//
//	request.field-name  a field name of the query, of a form or of a
//	                    multipart body that begins or ends with white
//	                    space, or holds a control byte
//
// It is refused, and reported only when the pack arms it alert_only; like
// any rule it can be excepted on a path. A space inside a name ("first
// name") is ordinary, and so is the key of a JSON document, which is data
// and not the name of a control.

// oddFieldName reports a name that begins or ends with white space or holds
// a control byte.
func oddFieldName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		if c := name[i]; c < 0x20 || c == 0x7F {
			return true
		}
	}
	first, _ := utf8.DecodeRuneInString(name)
	last, _ := utf8.DecodeLastRuneInString(name)
	return unicode.IsSpace(first) || unicode.IsSpace(last)
}

// escapeLeft reports a percent escape still in a name that was decoded
// once: "%20" sent as "%2520". A web server decodes once too and reads the
// three characters as part of the name.
func escapeLeft(name string) bool {
	for i := 0; i+2 < len(name); i++ {
		if name[i] != '%' {
			continue
		}
		if _, ok := unhex(name[i+1]); !ok {
			continue
		}
		if _, ok := unhex(name[i+2]); ok {
			return true
		}
	}
	return false
}

// namedFields reports a body whose content type gives it field names: a
// form or a multipart body.
func namedFields(contentType string) bool {
	mt := mediaType(contentType)
	return mt == "application/x-www-form-urlencoded" || strings.HasPrefix(mt, "multipart/")
}
