package center_test

import (
	"encoding/json"
	"testing"
	"time"

	"web-edge-agent/internal/center"
)

// FuzzInspectPack feeds outside bytes to the pack intake. It must refuse or
// describe a pack, and never panic.
func FuzzInspectPack(f *testing.F) {
	_, key := operatorKey(f)
	f.Add(seal(f, key, hostA, 1, time.Now()))
	f.Add([]byte(`{"format":"wea-pack/1","key":"","rule":{"body":"e30=","sig":""},"site":{"body":"eyJob3N0IjoiYSJ9","sig":""}}`))
	f.Add([]byte("{}"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		info, err := center.InspectPack(raw)
		if err == nil && (info.Host == "" || info.Sequence == 0) {
			t.Fatalf("accepted a pack with no host or sequence: %+v", info)
		}
	})
}

// FuzzCaseReport feeds outside bytes to the case intake of an enrolled host.
func FuzzCaseReport(f *testing.F) {
	dir := f.TempDir()
	now := time.Now()
	if err := center.InitCA(dir, []string{"127.0.0.1"}, now); err != nil {
		f.Fatal(err)
	}
	store, err := center.OpenStore(dir)
	if err != nil {
		f.Fatal(err)
	}
	ca, err := center.LoadCA(dir)
	if err != nil {
		f.Fatal(err)
	}
	tok, err := store.MintToken(hostA, time.Hour, now)
	if err != nil {
		f.Fatal(err)
	}
	_, csr := hostKey(f)
	if _, _, err := store.Enroll(ca, tok, csr, linux, now); err != nil {
		f.Fatal(err)
	}
	seed, _ := json.Marshal(caseAt(now))
	f.Add(seed)
	f.Add([]byte(`{"id":1,"rule":"x","action":"reject","state":"resolved","history":[{"from":"open","to":"resolved","cause":"operator_acknowledged"}]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var c center.CaseRecord
		if json.Unmarshal(raw, &c) != nil {
			return
		}
		if store.ReportCase(hostA, c) != nil {
			return
		}
		list, err := store.Cases(hostA)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range list {
			if k.ID == 0 || k.Rule == "" || k.OpenedAt.IsZero() {
				t.Fatalf("stored a case the intake should have refused: %+v", k)
			}
		}
	})
}
