package frontdoor

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"
)

// benchFields are the requests of the benchmark: the fields of the query
// and of the body.
func benchFields() map[string][2][]Field {
	small := formFields([]byte("name=Alice+Smith&email=alice%40example.org&message=Hello%2C+I+would+like+to+order+two+of+these."))
	var js bytes.Buffer
	js.WriteString(`{"items":[`)
	for i := 0; js.Len() < 8<<10; i++ {
		if i > 0 {
			js.WriteString(",")
		}
		fmt.Fprintf(&js, `{"id":%d,"title":"Item number %d, blue (large)","note":"Please deliver after 5pm; ring twice.","tags":["a","b"]}`, i, i)
	}
	js.WriteString(`]}`)
	json8k := bodyFields(js.Bytes(), "application/json")
	var form []string
	for i := 0; i < 64; i++ {
		form = append(form, fmt.Sprintf("field%d=value+%d+of+the+form", i, i))
	}
	form64 := formFields([]byte(strings.Join(form, "&")))
	var worst []Field
	for i := 0; i < 64; i++ {
		worst = append(worst, Field{Name: fmt.Sprintf("f%d", i), Value: []byte(strings.Repeat("a <b> c; ", 4096/9+1)[:4096])})
	}
	return map[string][2][]Field{
		"small-form":                   {nil, small},
		"json-8k":                      {nil, json8k},
		"form-64":                      {nil, form64},
		"worst-64x4096-query-and-body": {worst, worst},
	}
}

// BenchmarkForwarded is what the telemetry of section 6.11 costs a request
// that was sent on, after its fields were split: for a request of a source
// that was not refused on that path, which is nearly every request, and
// for one that was, whose shapes are computed.
func BenchmarkForwarded(b *testing.B) {
	vocab := productVocabulary()
	now := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	src := mustAddr(srcA)
	for _, name := range []string{"small-form", "json-8k", "form-64", "worst-64x4096-query-and-body"} {
		f := benchFields()[name]
		for _, wanted := range []bool{false, true} {
			label := name + "/other-source"
			if wanted {
				label = name + "/source-was-refused-here"
			}
			b.Run(label, func(b *testing.B) {
				m := newMisses()
				m.enable()
				// Some other source was refused, so the tables are not empty.
				m.noteRefusal(mustAddr(srcB), "/other", "other", false, now)
				if wanted {
					m.noteRefusal(src, "/p", "other", false, now)
				}
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					m.forwarded(vocab, &Config{}, src, "/p", passed{query: f[0], body: f[1], bodyType: "form"}, now)
				}
			})
		}
	}
}
