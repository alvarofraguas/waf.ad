package frontdoor

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/pack"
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

// BenchmarkRefusedMatch is what a request costs that a pattern of the pack
// refuses for one value of a held body of 64 values of 1 KiB, with the
// telemetry of section 6.11 off and on: the difference is what is computed
// for the count of the rule, the shape of the refused value and the start
// of a near record, each from one reading of where the match stands.
func BenchmarkRefusedMatch(b *testing.B) {
	const size = 1020
	var form []string
	for i := 0; i < 63; i++ {
		form = append(form, fmt.Sprintf("f%d=%s", i, strings.Repeat("a+b+c+", size/6)))
	}
	form = append(form, "note="+string(marker))
	req := post("/form", "application/x-www-form-urlencoded", []byte(strings.Join(form, "&")))
	for _, level := range []int{TelemetryOff, TelemetryKeep} {
		b.Run(fmt.Sprintf("level-%d", level), func(b *testing.B) {
			s := missSite(b, level)
			cfg := *s.cfg
			cfg.RefusedRequests = 0
			s.cfg = &cfg
			s.srv.SetConfig(&cfg)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if i == 0 && s.srv.Stats.Streamed.Load() != 0 {
					b.Fatal("the body was not held")
				}
				if r := s.do(from(i%150+1), req); r.Status != 403 {
					b.Fatalf("status %d %v", r.Status, r.Err)
				}
			}
		})
	}
}

// BenchmarkManyPatternsOneBody is a body near the hold limit that 150
// automated patterns match in its last part: what placing their matches
// costs a request, at level 0, where nothing is placed, and above it.
func BenchmarkManyPatternsOneBody(b *testing.B) {
	var added []pack.Pattern
	var marks strings.Builder
	for i := 0; i < 150; i++ {
		mark := fmt.Sprintf("<fixture|many%d>", i)
		added = append(added, pack.Pattern{ID: fmt.Sprintf("auto.sqli-fixture-many%d", i), Where: "body", Match: []byte(mark)})
		marks.WriteString(mark)
	}
	body := "pad=" + strings.Repeat("a+b+c+", (61<<10)/6) + "&note=" + marks.String()
	req := post("/search", "application/x-www-form-urlencoded", []byte(body))
	for _, level := range []int{TelemetryOff, TelemetryKeep} {
		b.Run(fmt.Sprintf("level-%d", level), func(b *testing.B) {
			s := newSite(b, nil)
			p := fixturePack(b)
			p.Rule.Patterns = append(p.Rule.Patterns, added...)
			cfg, err := FromPack(p)
			if err != nil {
				b.Fatal(err)
			}
			cfg.SetAuto(1, added)
			cfg.Telemetry = level
			s.cfg = cfg
			s.srv.SetConfig(cfg)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if r := s.do(from(i%150+1), req); r.Status != 200 {
					b.Fatalf("status %d %v", r.Status, r.Err)
				}
			}
			b.StopTimer()
			if s.srv.Stats.Streamed.Load() != 0 {
				b.Fatal("the body was not held")
			}
			if local, _ := s.matched(added[0].ID); local != uint64(b.N) {
				b.Fatalf("the first pattern matched %d of %d requests", local, b.N)
			}
		})
	}
}
