package frontdoor

import (
	"bufio"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"web-edge-agent/internal/pack"
)

// scalePatterns returns the pattern list of this repository with n
// synthetic literal patterns after it. The synthetic ones have the lengths
// and the places of the real list (query and body, 6 to 24 bytes) and are
// made of fixture words, so they say nothing about any request.
func scalePatterns(tb testing.TB, n int) []pack.Pattern {
	tb.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "packs", "rules", "core.json"))
	if err != nil {
		tb.Fatal(err)
	}
	var part struct {
		Patterns []pack.Pattern `json:"patterns"`
	}
	if err := json.Unmarshal(data, &part); err != nil {
		tb.Fatal(err)
	}
	rnd := rand.New(rand.NewSource(1))
	const letters = "abcdefghijklmnopqrstuvwxyz0123456789 ._-=()'/"
	for i := 0; i < n; i++ {
		b := make([]byte, 6+rnd.Intn(19))
		for j := range b {
			b[j] = letters[rnd.Intn(len(letters))]
		}
		where := "query"
		if i%2 == 1 {
			where = "body"
		}
		part.Patterns = append(part.Patterns, pack.Pattern{ID: fmt.Sprintf("fixture.scale-%d-%s", i, where), Where: where, Match: b})
	}
	return part.Patterns
}

var scaleSizes = []int{0, 5000, 20000, 50000}

// BenchmarkMatcherBuild is what a front door pays at start, and at each new
// pack or rules update, to compile the pattern list: the time of one build,
// and the memory the compiled matcher keeps ("kept-MB"). Run one size with
// -benchtime 1x under a process timer to read the peak of the build.
func BenchmarkMatcherBuild(b *testing.B) {
	for _, n := range scaleSizes {
		patterns := scalePatterns(b, n)
		b.Run(fmt.Sprintf("plus-%d", n), func(b *testing.B) {
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			var m *Matcher
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				m = NewMatcher(patterns)
			}
			b.StopTimer()
			runtime.GC()
			runtime.ReadMemStats(&after)
			b.ReportMetric(float64(int64(after.HeapAlloc)-int64(before.HeapAlloc))/(1<<20), "kept-MB")
			b.ReportMetric(float64(len(patterns)), "patterns")
			runtime.KeepAlive(m)
		})
	}
}

// BenchmarkMatcherScan is what one request pays: the same head and the same
// body against each list, so the cost per byte can be read against the
// number of patterns.
func BenchmarkMatcherScan(b *testing.B) {
	req, err := ReadRequest(bufio.NewReader(strings.NewReader("GET /shop/list?category=fixture+words&page=12&sort=price-asc&q=an+ordinary+search+for+garden+chairs HTTP/1.1\r\n"+
		"Host: www.fixture.example\r\nUser-Agent: fixture-client/1.0\r\nAccept: text/html\r\nCookie: sid=fixturefixturefixture\r\n\r\n")), Limits{Hosts: map[string]bool{"www.fixture.example": true}})
	if err != nil {
		b.Fatal(err)
	}
	body := []byte("name=Fixture+Person&street=12+Example+Road&city=Fixtureville&note=please+leave+the+parcel+with+the+neighbour+at+number+14&")
	for len(body) < 4096 {
		body = append(body, body...)
	}
	for _, n := range scaleSizes {
		m := NewMatcher(scalePatterns(b, n))
		b.Run(fmt.Sprintf("plus-%d", n), func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			for i := 0; i < b.N; i++ {
				if hits := m.MatchHead(req); len(hits) != 0 {
					b.Fatalf("an ordinary request matched: %+v", hits)
				}
				scan := m.NewBodyScan()
				scan.Write(body)
				scan.Finish()
			}
		})
	}
}
