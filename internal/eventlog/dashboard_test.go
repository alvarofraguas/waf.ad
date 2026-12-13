package eventlog

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The Kibana dashboard that ships with the documentation charts only keys
// the documentation describes, and every chart is on the dashboard.
func TestKibanaDashboardUsesDocumentedKeys(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "siem.md"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(filepath.Join("..", "..", "docs", "siem-kibana-dashboard.ndjson"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	type object struct {
		Type       string `json:"type"`
		ID         string `json:"id"`
		Attributes struct {
			State struct {
				DatasourceStates struct {
					FormBased struct {
						Layers map[string]struct {
							Columns map[string]struct {
								SourceField string `json:"sourceField"`
							} `json:"columns"`
						} `json:"layers"`
					} `json:"formBased"`
				} `json:"datasourceStates"`
			} `json:"state"`
		} `json:"attributes"`
		References []struct {
			Type string `json:"type"`
			ID   string `json:"id"`
		} `json:"references"`
	}
	charts := map[string]bool{}
	onDashboard := map[string]bool{}
	dashboards := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<20), 1<<20)
	for sc.Scan() {
		var o object
		if err := json.Unmarshal(sc.Bytes(), &o); err != nil {
			t.Fatalf("a line of the dashboard file is not JSON: %v", err)
		}
		switch o.Type {
		case "lens":
			charts[o.ID] = true
			fields := 0
			for _, layer := range o.Attributes.State.DatasourceStates.FormBased.Layers {
				for _, col := range layer.Columns {
					fields++
					if col.SourceField == "___records___" {
						continue
					}
					if !strings.Contains(string(doc), "`"+col.SourceField+"`") {
						t.Errorf("chart %s uses %s, which docs/siem.md does not describe", o.ID, col.SourceField)
					}
				}
			}
			if fields == 0 {
				t.Errorf("chart %s has no columns", o.ID)
			}
		case "dashboard":
			dashboards++
			for _, r := range o.References {
				onDashboard[r.ID] = true
			}
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if dashboards != 1 || len(charts) == 0 {
		t.Fatalf("the file holds %d dashboards and %d charts", dashboards, len(charts))
	}
	for id := range charts {
		if !onDashboard[id] {
			t.Errorf("chart %s is not on the dashboard", id)
		}
	}
}
