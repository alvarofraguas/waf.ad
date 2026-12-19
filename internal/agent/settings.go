package agent

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
)

// Host settings (SPEC.md section 11.5). A short, closed list of thresholds
// that say how the agent runs the host's own upkeep can be set on the host,
// over what the pack says: the pack's value is the default and the host's
// value is the one in force. Nothing that decides what the front door
// refuses, or what the agent contains, is on the list: those stay in the
// signed pack only.
//
// A value is set by "agent settings" on the host, or by the operator's
// button on a case. Both write DIR/settings.json. The agent reads the file
// on each pass, and a change it did not make itself opens one alert case
// that names the setting, the old value and the new one, so no value
// changes without the operator being told.
//
// A pack that sets the threshold "host-settings" to 0 pins every setting to
// the pack: the file is still read and reported, and nothing in it is in
// force.
const (
	FileSettings = "settings.json"

	// ThresholdHostSettings: 1 (the default) lets the host's values stand
	// over the pack's, 0 pins every setting to the pack.
	ThresholdHostSettings = "host-settings"

	// ThresholdTelemetry says what the host keeps and sends about its own
	// running (SPEC.md section 6.11): 0 nothing, 1 the shapes of requests
	// that passed the front door from a source it had just refused are kept
	// on the host and in the operator's own log, 2 those shapes and a daily
	// usage record are also sent to the project, with nothing that names
	// the host.
	ThresholdTelemetry = "telemetry"
	// telemetryDefault is the level in force when neither the pack nor
	// the host names one: on, unless somebody turns it off.
	telemetryDefault = frontdoor.TelemetrySend

	// RuleHostSetting is the rule of the case a changed setting opens.
	RuleHostSetting = "host.setting-changed"
)

// HostSetting is one setting of the list.
type HostSetting struct {
	Name     string
	Min, Max uint64
	// Default is the value in force when neither the pack nor the host
	// names one.
	Default uint64
	About   string
}

// HostSettings returns the list, in the order "agent settings" prints it.
func HostSettings() []HostSetting {
	return []HostSetting{
		{ThresholdSecurityUpdates, 0, 2, 1, "security updates: 0 off, 1 on, 2 on and a set that fixes a known exploited id installs without a tap"},
		{ThresholdRebootPreapproved, 0, 1, 0, "the host may restart by itself to finish security updates: 0 no, 1 yes"},
		{ThresholdRebootWindowStart, 0, 23, 3, "hour of the day, host time, the restart window opens"},
		{ThresholdRebootWindowHours, 1, 24, 2, "length of the restart window in hours"},
		{ThresholdCVELookup, 0, 1, 1, "ask the public catalogue about the software of the kinds of attack seen: 0 no, 1 yes"},
		{ThresholdRuleUpdates, 0, 1, 1, "take the project's signed rules updates by itself: 0 no, 1 yes"},
		{ThresholdTelemetry, 0, 2, telemetryDefault, "what the host keeps and sends about its running: 0 nothing, 1 shapes of requests that passed after a refusal stay on this host and in your own log, 2 (the default) those shapes, the range each published rule was seen in that day and a daily usage record also go to the project, sealed, with nothing that names the host"},
	}
}

func hostSetting(name string) (HostSetting, bool) {
	for _, s := range HostSettings() {
		if s.Name == name {
			return s, true
		}
	}
	return HostSetting{}, false
}

// ErrHostSetting is returned for a name that is not on the list or a value
// outside the setting's range.
var ErrHostSetting = errors.New("not a host setting")

// ErrSettingsPinned is returned for a change the pack in force does not
// allow.
var ErrSettingsPinned = errors.New("the pack in force pins the host settings")

type settingsFile struct {
	Values map[string]uint64 `json:"values,omitempty"`
	// TelemetryLeft counts the times "agent settings" wrote a value of
	// "telemetry" other than 2, or took the host's value away. The agent
	// keeps the number it last saw with what it sends: a different one
	// says the level left 2 since, also when it reads 2 again by the
	// agent's next pass.
	TelemetryLeft uint64 `json:"telemetry_left,omitempty"`
}

// telemetryLeft reads that count; 0 when the file cannot be read.
func telemetryLeft(dir string) uint64 {
	var f settingsFile
	readJSON(filepath.Join(dir, FileSettings), &f)
	return f.TelemetryLeft
}

// ReadHostSettings returns the values DIR/settings.json holds. A name that
// is not on the list and a value outside its range are left out and
// counted: the file is written by hand on some hosts.
func ReadHostSettings(dir string) (values map[string]uint64, ignored int, err error) {
	var f settingsFile
	if _, err := readJSON(filepath.Join(dir, FileSettings), &f); err != nil {
		return nil, 0, err
	}
	values = map[string]uint64{}
	for name, v := range f.Values {
		s, ok := hostSetting(name)
		if !ok || v < s.Min || v > s.Max {
			ignored++
			continue
		}
		values[name] = v
	}
	return values, ignored, nil
}

// writeHostSettings writes the values. changed names the setting that was
// written, and two says whether "telemetry" is 2 by the host's value after
// it.
func writeHostSettings(dir string, values map[string]uint64, changed string) error {
	f := settingsFile{Values: values, TelemetryLeft: telemetryLeft(dir)}
	if v, ok := values[ThresholdTelemetry]; changed == ThresholdTelemetry && (!ok || v != uint64(frontdoor.TelemetrySend)) {
		f.TelemetryLeft++
	}
	return writeJSON(filepath.Join(dir, FileSettings), &f)
}

// SetHostSetting writes one value to DIR/settings.json. The running agent
// takes it on its next pass.
func SetHostSetting(dir, name string, value uint64) error {
	s, ok := hostSetting(name)
	if !ok {
		return fmt.Errorf("%w: %q", ErrHostSetting, name)
	}
	if value < s.Min || value > s.Max {
		return fmt.Errorf("%w: %s takes %d to %d", ErrHostSetting, name, s.Min, s.Max)
	}
	values, _, err := ReadHostSettings(dir)
	if err != nil {
		return err
	}
	values[name] = value
	return writeHostSettings(dir, values, name)
}

// UnsetHostSetting removes one value, so the pack's is in force again.
func UnsetHostSetting(dir, name string) error {
	if _, ok := hostSetting(name); !ok {
		return fmt.Errorf("%w: %q", ErrHostSetting, name)
	}
	values, _, err := ReadHostSettings(dir)
	if err != nil {
		return err
	}
	delete(values, name)
	return writeHostSettings(dir, values, name)
}

// hostSettingsAllowed reports whether the pack lets the host's values stand.
func hostSettingsAllowed(p *pack.Pack) bool {
	return p == nil || threshold(p, ThresholdHostSettings, 1) == 1
}

// PrintHostSettings writes, for each setting, the value in force and where
// it comes from.
func PrintHostSettings(dir string, w io.Writer) error {
	values, ignored, err := ReadHostSettings(dir)
	if err != nil {
		return err
	}
	var p *pack.Pack
	var host HostRecord
	if _, err := readJSON(filepath.Join(dir, FileHost), &host); err == nil && host.Host != "" {
		if store, err := openStore(dir, host.Host, cases.NewBook()); err == nil {
			p = store.Current()
		}
	}
	allowed := hostSettingsAllowed(p)
	for _, s := range HostSettings() {
		value, from := s.Default, "default"
		if p != nil {
			if v, ok := p.Site.Thresholds[s.Name]; ok {
				value, from = v, "pack"
			}
		}
		note := ""
		if v, ok := values[s.Name]; ok {
			if allowed {
				note = fmt.Sprintf(" (%s: %d)", from, value)
				value, from = v, "host"
			} else {
				note = fmt.Sprintf(" (host: %d, not in force)", v)
			}
		}
		fmt.Fprintf(w, "%s = %d  [%s]%s\n    %s\n", s.Name, value, from, note, s.About)
	}
	if !allowed {
		fmt.Fprintf(w, "the pack in force sets %s to 0: every setting is the pack's\n", ThresholdHostSettings)
	}
	if ignored > 0 {
		fmt.Fprintf(w, "%d entries of %s are not on the list or outside their range and are ignored\n", ignored, FileSettings)
	}
	return nil
}

// setting is threshold for a name that may be a host setting: the host's
// value when there is one and the pack allows it, the pack's otherwise.
func (a *Agent) setting(p *pack.Pack, name string, fallback int) int {
	if v, ok := a.st.Settings[name]; ok && hostSettingsAllowed(p) {
		if _, listed := hostSetting(name); listed {
			return int(v)
		}
	}
	return threshold(p, name, fallback)
}

// pollSettings takes DIR/settings.json. A value that differs from the one
// the agent last took opens an alert case, once for the change.
func (a *Agent) pollSettings(now time.Time) {
	stamp, stable := stableFileStamp(filepath.Join(a.dir, FileSettings))
	if stable && a.settingsChecked && stamp == a.settingsStamp {
		return
	}
	values, ignored, err := ReadHostSettings(a.dir)
	if err != nil {
		a.settingsChecked = false
		if !a.settingsBad {
			a.settingsBad = true
			a.logf("host settings: %s cannot be read, the values last taken stay in force: %v", FileSettings, err)
		}
		return
	}
	a.settingsStamp, a.settingsChecked = stamp, stable
	if ignored > 0 && !a.settingsBad {
		a.logf("host settings: %d entries of %s are not on the list or outside their range and are ignored", ignored, FileSettings)
	}
	a.settingsBad = ignored > 0
	var changed []string
	for _, s := range HostSettings() {
		was, had := a.st.Settings[s.Name]
		is, has := values[s.Name]
		if had == has && was == is {
			continue
		}
		changed = append(changed, s.Name+" "+settingWords(was, had)+" -> "+settingWords(is, has))
	}
	if len(changed) == 0 {
		return
	}
	sort.Strings(changed)
	a.st.Settings, a.dirty = values, true
	if len(values) == 0 {
		a.st.Settings = nil
	}
	detail := strings.Join(changed, "; ")
	a.logf("host settings: %s", detail)
	reason := "A host setting was changed on the host: " + detail + "."
	if !hostSettingsAllowed(a.store.Current()) {
		reason += " The pack in force pins the host settings, so the pack's values stay in force."
	}
	key := hashKey("host-setting", detail+"\x00"+strconv.FormatInt(now.Unix(), 10))
	if _, _, err := a.book.OpenOnce(cases.Spec{Key: key, Rule: RuleHostSetting, Action: cases.AlertOnly,
		State: cases.Open, Reason: reason}, now); err != nil {
		a.logf("host settings: %v", err)
	}
}

func settingWords(v uint64, set bool) string {
	if !set {
		return "unset"
	}
	return strconv.FormatUint(v, 10)
}

// setByOperator is a value the operator's button sets: it is written to the
// file and taken at once, and opens no case of its own, because the case the
// button is on records it.
func (a *Agent) setByOperator(name string, value uint64) error {
	if !hostSettingsAllowed(a.store.Current()) {
		return ErrSettingsPinned
	}
	if err := SetHostSetting(a.dir, name, value); err != nil {
		return err
	}
	if a.st.Settings == nil {
		a.st.Settings = map[string]uint64{}
	}
	a.st.Settings[name], a.dirty = value, true
	a.logf("host settings: %s set to %d by the operator's button", name, value)
	return nil
}
