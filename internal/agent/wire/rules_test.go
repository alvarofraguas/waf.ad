package wire

import (
	"bytes"
	"strings"
	"testing"
)

func TestRulesMessages(t *testing.T) {
	line, err := EncodeRulesGet(4, 12, false)
	if err != nil {
		t.Fatal(err)
	}
	m, err := DecodeFromAgent(bytes.TrimSpace(line))
	if q, ok := m.(RulesGet); err != nil || !ok || q.ID != 4 || q.Have != 12 {
		t.Fatalf("rulesget: %+v, %v", m, err)
	}
	if _, err := DecodeFromNotifier(bytes.TrimSpace(line)); err == nil {
		t.Fatal("the agent's question was read as an answer")
	}
	// The question for the automated update says so, and only then.
	if bytes.Contains(line, []byte("auto")) {
		t.Fatalf("the question for the release update: %s", line)
	}
	line, err = EncodeRulesGet(5, 40, true)
	if err != nil {
		t.Fatal(err)
	}
	m, err = DecodeFromAgent(bytes.TrimSpace(line))
	if q, ok := m.(RulesGet); err != nil || !ok || q.ID != 5 || q.Have != 40 || !q.Auto {
		t.Fatalf("rulesget for the automated update: %+v, %v", m, err)
	}
	if _, err := EncodeRulesGet(0, 1, false); err == nil {
		t.Fatal("a question with no id")
	}

	file := []byte(strings.Repeat("fixture ", 1000))
	for _, data := range [][]byte{file, nil} {
		line, err := EncodeRulesGot(4, data)
		if err != nil {
			t.Fatal(err)
		}
		m, err := DecodeFromNotifier(bytes.TrimSpace(line))
		r, ok := m.(RulesGot)
		if err != nil || !ok || r.ID != 4 || r.Read != (data != nil) {
			t.Fatalf("rulesgot: %+v, %v", m, err)
		}
		if got, err := r.Bytes(); r.Read && (err != nil || !bytes.Equal(got, data)) {
			t.Fatalf("file: %d bytes, %v", len(got), err)
		}
	}
	// The largest file the format allows travels in one line.
	if _, err := EncodeRulesGot(4, make([]byte, MaxRules)); err != nil {
		t.Fatalf("a file at the bound: %v", err)
	}
	if _, err := EncodeRulesGot(4, make([]byte, MaxRules+1)); err == nil {
		t.Fatal("a file over the bound")
	}
	for _, bad := range []string{
		`{"type":"rulesgot","v":1,"id":4,"read":true}`,
		`{"type":"rulesgot","v":1,"id":4,"data":"Zml4dHVyZQ=="}`,
		`{"type":"rulesgot","v":1,"id":0}`,
	} {
		if _, err := DecodeFromNotifier([]byte(strings.Replace(bad, `"v":1`, `"v":`+itoa(Version), 1))); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}
