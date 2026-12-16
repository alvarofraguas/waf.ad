package agent

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/telegram"
)

func settingCases(a *Agent) []cases.Case {
	var out []cases.Case
	for _, c := range a.Book().List() {
		if c.Rule == RuleHostSetting {
			out = append(out, c)
		}
	}
	return out
}

// A value set on the host stands over the pack's, the agent takes it on its
// next pass, and the change opens one alert case that names it.
func TestHostSettingStandsOverThePack(t *testing.T) {
	u := newUpdates(t, func(_ *pack.RulePart, site *pack.SitePart) {
		site.Thresholds = map[string]uint64{ThresholdRebootPreapproved: 0, ThresholdRebootWindowStart: 5}
	})
	if u.a.rebootPreapproved() {
		t.Fatal("pre-approved before any change")
	}
	if err := SetHostSetting(u.dir, ThresholdRebootPreapproved, 1); err != nil {
		t.Fatal(err)
	}
	if u.a.rebootPreapproved() {
		t.Fatal("the value was in force before the agent took the file")
	}
	u.a.pollSettings(t0)
	if !u.a.rebootPreapproved() {
		t.Fatal("the host's value is not in force")
	}
	got := settingCases(u.a)
	if len(got) != 1 || got[0].Action != cases.AlertOnly || !strings.Contains(got[0].Reason, "reboot-preapproved unset -> 1") {
		t.Fatalf("cases: %+v", got)
	}
	// The same file again opens nothing.
	u.a.pollSettings(t0.Add(time.Minute))
	if n := len(settingCases(u.a)); n != 1 {
		t.Fatalf("%d cases after a pass without a change", n)
	}
	// The pack's own value of another setting still counts.
	if p := u.a.store.Current(); u.a.setting(p, ThresholdRebootWindowStart, 3) != 5 {
		t.Fatal("a setting the host did not set lost the pack's value")
	}
	// Unset: the pack's value is back, and that is a change too.
	if err := UnsetHostSetting(u.dir, ThresholdRebootPreapproved); err != nil {
		t.Fatal(err)
	}
	u.a.pollSettings(t0.Add(2 * time.Minute))
	if u.a.rebootPreapproved() || len(settingCases(u.a)) != 2 || u.a.st.Settings != nil {
		t.Fatalf("after unset: pre-approved %v, cases %d, state %v", u.a.rebootPreapproved(), len(settingCases(u.a)), u.a.st.Settings)
	}
}

// A pack that sets host-settings to 0 pins every setting: the file is read
// and told, and nothing in it is in force.
func TestHostSettingsPinnedByThePack(t *testing.T) {
	u := newUpdates(t, func(_ *pack.RulePart, site *pack.SitePart) {
		site.Thresholds = map[string]uint64{ThresholdHostSettings: 0}
	})
	if err := SetHostSetting(u.dir, ThresholdRebootPreapproved, 1); err != nil {
		t.Fatal(err)
	}
	u.a.pollSettings(t0)
	if u.a.rebootPreapproved() {
		t.Fatal("a pinned setting took the host's value")
	}
	got := settingCases(u.a)
	if len(got) != 1 || !strings.Contains(got[0].Reason, "pins the host settings") {
		t.Fatalf("cases: %+v", got)
	}
	if err := u.a.setByOperator(ThresholdRebootPreapproved, 1); !errors.Is(err, ErrSettingsPinned) {
		t.Fatalf("the button under a pinning pack: %v", err)
	}
	var out bytes.Buffer
	if err := PrintHostSettings(u.dir, &out); err != nil || !strings.Contains(out.String(), "not in force") {
		t.Fatalf("print: %v\n%s", err, out.String())
	}
}

// Only the names of the list, inside their ranges, are taken: from the
// command and from a file written by hand.
func TestHostSettingsClosedList(t *testing.T) {
	dir := t.TempDir()
	for name, value := range map[string]uint64{"max-body-bytes": 1, "source-rate-requests": 1, ThresholdHostSettings: 1, ThresholdRebootPreapproved: 2, ThresholdRebootWindowHours: 0} {
		if err := SetHostSetting(dir, name, value); !errors.Is(err, ErrHostSetting) {
			t.Fatalf("%s=%d: %v", name, value, err)
		}
	}
	if err := UnsetHostSetting(dir, "max-body-bytes"); !errors.Is(err, ErrHostSetting) {
		t.Fatalf("unset of a name off the list: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, FileSettings)); !os.IsNotExist(err) {
		t.Fatalf("a refused value wrote the file: %v", err)
	}
	hand := `{"values":{"max-body-bytes":1,"reboot-preapproved":7,"reboot-window-hours":4}}`
	if err := os.WriteFile(filepath.Join(dir, FileSettings), []byte(hand), 0o600); err != nil {
		t.Fatal(err)
	}
	values, ignored, err := ReadHostSettings(dir)
	if err != nil || ignored != 2 || !reflect.DeepEqual(values, map[string]uint64{ThresholdRebootWindowHours: 4}) {
		t.Fatalf("values %v, ignored %d, err %v", values, ignored, err)
	}
	// Every setting of the list is a threshold the pack knows, with the
	// same range.
	for _, s := range HostSettings() {
		if s.Default < s.Min || s.Default > s.Max {
			t.Fatalf("%s: default %d outside %d..%d", s.Name, s.Default, s.Min, s.Max)
		}
	}
}

// The operator's button on a case that waits for a restart sets the host
// setting. The restart then follows the rule of a pre-approved one, and the
// button is not offered again.
func TestPreapproveRebootByTap(t *testing.T) {
	u := newUpdates(t, nil)
	c, rec := u.installed(t)
	if !reflect.DeepEqual(u.a.pending(c), []telegram.Kind{telegram.RebootHost, telegram.PreapproveReboot}) {
		t.Fatalf("pending %v", u.a.pending(c))
	}
	if err := u.tap(c.ID, "preapprove_reboot", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if !u.a.rebootPreapproved() || rec.Stage != updReboot {
		t.Fatalf("pre-approved %v, stage %s", u.a.rebootPreapproved(), rec.Stage)
	}
	if values, _, err := ReadHostSettings(u.dir); err != nil || values[ThresholdRebootPreapproved] != 1 {
		t.Fatalf("file: %v %v", values, err)
	}
	if !reflect.DeepEqual(u.a.pending(c), []telegram.Kind{telegram.RebootHost}) {
		t.Fatalf("pending after the tap %v", u.a.pending(c))
	}
	if d := u.a.extras[c.ID].Detail; !strings.Contains(d, "It restarts by itself") {
		t.Fatalf("detail: %q", d)
	}
	// The button's own change opens no case when the file is read next.
	u.a.pollSettings(t0.Add(time.Hour + time.Minute))
	if n := len(settingCases(u.a)); n != 0 {
		t.Fatalf("%d setting cases after the operator's own tap", n)
	}
}
