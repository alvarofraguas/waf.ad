package frontdoor

import (
	"strings"
	"testing"
	"time"
)

// Markup that runs script or loads content from elsewhere is that shape in
// every spelling of the tag; text formatting, links, images and code that
// only looks like a tag are not.
func TestActiveMarkup(t *testing.T) {
	for _, v := range []string{
		`<script>fixture()</script>`,
		`<SCRIPT SRC=//other.example/a.js>`,
		`<script/x>`,
		"<script\n>",
		`<iframe src=//other.example/>`,
		`<iframe/src="//other.example/">`,
		`<IFRAME width=1 SRC = '//other.example/'>`,
		`<iframe srcdoc="a">`,
		`<frame src=a>`,
		`<object data=//other.example/a>`,
		`<object type="text/html" data="a">`,
		`<embed src=//other.example/a>`,
		`<applet code=a>`,
		`<form action=//other.example/>`,
		`<form method=post action="//other.example/">`,
		`<button formaction=//other.example/>a</button>`,
		`<base href=//other.example/>`,
		`<link rel=stylesheet href=//other.example/a.css>`,
		`<meta http-equiv=refresh content="0;url=//other.example/">`,
		`<meta content="0;url=//other.example/" http-equiv=refresh>`,
		`<p onclick=fixture()>a</p>`,
		`<p ONCLICK = "fixture()">a</p>`,
		`<div/onpointerenter=fixture()>`,
		"<b\tonbeforetoggle=fixture()>",
		`<svg onload=fixture()>`,
		`<svg/onload=fixture()>`,
		`<math href=a onmouseover=fixture()>`,
		`<details open ontoggle=fixture()>`,
		`<x-fixture onfocus=fixture() tabindex=1>`,
		`<img alt="a > b" src=x onerror=fixture()>`,
		`<a href=javascript:fixture()>a</a>`,
		`<a href="JavaScript:fixture()">a</a>`,
		`<a href=" javascript:fixture()">a</a>`,
		"<a href=\"java\tscript:fixture()\">a</a>",
		`<a href="&#106;avascript:fixture()">a</a>`,
		`<a href="&#x6A;avascript&colon;fixture()">a</a>`,
		`<a href="jav&Tab;ascript:fixture()">a</a>`,
		`<a href='vbscript:fixture'>a</a>`,
		`<a href="data:text/html,a">a</a>`,
		`<svg><a xlink:href="javascript:fixture()">`,
		`<svg><set attributeName=href to=javascript:fixture()>`,
		`text before <p>and</p> <iframe src=a> after`,
		`<p title="<iframe src=a>">`,
	} {
		if !activeMarkup([]byte(v)) {
			t.Errorf("%q is not read as active markup", v)
		}
	}
	for _, v := range []string{
		`<p>Hello <b>world</b></p>`,
		`<p class="note">Hello</p>`,
		`<a href="https://www.fixture.example/">a link</a>`,
		`<a href="/help#online" title="on=1">help</a>`,
		`<a href="mailto:info@fixture.example">write</a>`,
		`<img src="images/a.png" alt="A photo" width=200>`,
		`<table><tr><td align="left">a</td></tr></table>`,
		`<span style="color:red">red</span>`,
		`<h1 id="top">Title</h1><hr><br/>`,
		`<ul><li>one</li><li>two</li></ul>`,
		`<blockquote cite="https://www.fixture.example/">a</blockquote>`,
		`<pre><code class="language-go">x := 1</code></pre>`,
		`<input type="checkbox" name="online" value="on">`,
		`<option value="on" selected>On</option>`,
		`<video src="a.mp4" controls></video>`,
		`<object>`,
		`<form>`,
		`<iframe>`,
		`<link>`,
		`<meta name="description" content="a">`,
		`<meta charset="utf-8">`,
		`List<Object> items = new ArrayList<>();`,
		`Map<String, Object> m;`,
		`Promise<Form> load(): Optional<Link>`,
		`if (a<b && c>d) on = 1`,
		`for (i=0;i<n;i++) x=1`,
		`x<y onward`,
		`a < b and on=1 > c`,
		`5 < 7 and 9 > 3`,
		`I <3 this shop, on=off`,
		`the onclick= attribute runs a script`,
		`href=javascript: is a URL scheme`,
		`<on=1>`,
		`<p on=1>`,
		`<p data-onclick="a">`,
		`<p on-tap="a">`,
		`<a href="/javascript:guide">a</a>`,
		`<a href="https://www.fixture.example/javascript:">a</a>`,
		`<a title="javascript is fun">a</a>`,
		`<a href="#javascript:">a</a>`,
		`</script>`,
		`</iframe>`,
		`<`,
		`<a href=`,
		``,
	} {
		if activeMarkup([]byte(v)) {
			t.Errorf("%q is read as active markup", v)
		}
	}
}

// A megabyte of tags that never close is read in time that grows with its
// length and no faster: what reading it costs is held to a number of bytes
// for each byte of the value (readBudget). The time is compared with that
// of a sixteenth of the value, measured in the same run on the same
// machine, so a slow or busy machine changes both: reading every tag to the
// end of the value would take 256 times as long, and the bound is 3 times
// the 16 that the length explains.
func TestActiveMarkupIsBounded(t *testing.T) {
	const whole, part = 1 << 20, 1 << 16
	// best is the shortest of some readings of n bytes of unit repeated.
	best := func(unit string, n, readings int) (d time.Duration, got bool) {
		value := []byte(strings.Repeat(unit, n/len(unit)))
		for i := 0; i < readings; i++ {
			start := time.Now()
			got = activeMarkup(value)
			if took := time.Since(start); i == 0 || took < d {
				d = took
			}
		}
		return d, got
	}
	for _, unit := range []string{"<a ", "<a b='", "<a b=\"c\" ", "<a>"} {
		small, _ := best(unit, part, 5)
		// A reading too short to time is taken as this long.
		small = max(small, 100*time.Microsecond)
		large, got := best(unit, whole, 2)
		if limit := 3 * (whole / part) * small; large > limit {
			t.Errorf("%q repeated: %v for %d bytes and %v for %d, more than the %v the length explains", unit, large, whole, small, part, limit)
		}
		t.Logf("%q repeated: %v for %d bytes, %v for %d: %.1f times", unit, large, whole, small, part, float64(large)/float64(small))
		if unit == "<a>" && got {
			t.Errorf("%q repeated is read as active markup", unit)
		}
	}
}

// The rule is judged in the query and in every kind of held body.
func TestActiveMarkupRule(t *testing.T) {
	m := NewMatcher(nil)
	for _, v := range []string{`<iframe src=//other.example/>`, `<p onclick=fixture()>a</p>`, `<a href=javascript:fixture()>a</a>`} {
		for place, raw := range ordinaryRequests(v) {
			if got := contentRules(t, m, raw, 1<<16); len(got) != 1 || got[0] != RuleActiveMarkup {
				t.Errorf("%q as %s: %v", v, place, got)
			}
		}
		twice := []byte("GET /search?q=" + strings.ReplaceAll(valueEscape(v), "%", "%25") + " HTTP/1.1\r\nHost: " + ruleHost + "\r\n\r\n")
		if got := contentRules(t, m, twice, 1<<16); len(got) != 1 {
			t.Errorf("%q encoded twice: %v", v, got)
		}
	}
	for place, raw := range ordinaryRequests(`<p>Hello <a href="https://www.fixture.example/">world</a></p>`) {
		if got := contentRules(t, m, raw, 1<<16); len(got) != 0 {
			t.Errorf("rich text as %s: %v", place, got)
		}
	}
}

// BenchmarkActiveMarkup is the cost of the rule on 4 KiB of a value: plain
// sentences, and rich text with a tag every few words.
func BenchmarkActiveMarkup(b *testing.B) {
	for name, unit := range map[string]string{
		"text":      "The parcel arrived two days late, but everything inside was fine. ",
		"rich-text": `<p class="note">The <b>parcel</b> arrived <a href="/orders/48213">two days late</a>.</p> `,
	} {
		value := []byte(strings.Repeat(unit, 4096/len(unit)+1)[:4096])
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(value)))
			for i := 0; i < b.N; i++ {
				if activeMarkup(value) {
					b.Fatal("found")
				}
			}
		})
	}
}
