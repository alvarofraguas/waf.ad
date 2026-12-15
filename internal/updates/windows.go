package updates

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Windows hosts (SPEC.md section 11.4). The host's own Windows Update Agent
// says which updates are not installed. The agent asks it through a fixed
// script that prints one JSON document of a fixed shape, and this file reads
// that document: nothing here runs a program or makes a call.
//
// Every field is text a program on the host printed. An update with an id
// that is not a GUID, a KB article that is not digits, or any other field
// outside what is checked below is left out: it never reaches a command
// line, the wire or a case.

// WUA names the Windows Update Agent where the other hosts name their
// package manager, and Windows is the distribution a question about its
// updates names.
const (
	WUA     = "wua"
	Windows = "windows"
)

// The ids Windows gives the classifications of an update. They are the same
// on every host and in every language; the names are not.
const (
	classSecurity     = "0fa1201d-4330-4fa8-8ae9-b877473b6441"
	classUpgrades     = "3689bdc8-b205-4af4-8d4a-a63924c5e9d5"
	classFeaturePacks = "b54e7d24-7add-428f-8b75-90a396fa584f"
	classServicePacks = "68c5b0a3-d1a6-4553-ae49-01d3a7827828"
	classDrivers      = "ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0"
)

// The numbers of the Windows Update Agent this reader uses.
const (
	wuaSoftware = 1 // the type of an update that is not a driver

	// The deployment actions that are not an install the host is offered:
	// an uninstall, a detection and an optional install.
	wuaActionUninstall = 2
	wuaActionDetect    = 3
	wuaActionOptional  = 4

	// WindowsInstall and WindowsUninstall are the operations of an entry of
	// the update history.
	WindowsInstall   = 1
	WindowsUninstall = 2

	// The results of an operation that count as done.
	wuaSucceeded           = 2
	wuaSucceededWithErrors = 3
)

const (
	// maxWindowsOutput bounds the document one script may print, in bytes.
	maxWindowsOutput = 8 << 20
	// maxWindowsListed bounds the updates read from one document, whatever
	// their kind.
	maxWindowsListed = 4096
	maxTitle         = 256
	maxProduct       = 128
	maxPerUpdate     = 16
)

var (
	updateIDRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	revisionRE = regexp.MustCompile(`^[0-9]{1,9}$`)
	kbRE       = regexp.MustCompile(`^KB[0-9]{6,8}$`)
	kbDigitsRE = regexp.MustCompile(`^[0-9]{6,8}$`)
	buildRE    = regexp.MustCompile(`^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}$`)
)

// ValidUpdateID reports whether s is the id of a Windows update: a GUID in
// lower case and nothing else.
func ValidUpdateID(s string) bool { return updateIDRE.MatchString(s) }

// ValidRevision reports whether s is the revision number of a Windows
// update: digits and nothing else.
func ValidRevision(s string) bool { return revisionRE.MatchString(s) }

// ValidKB reports whether s names one KB article: "KB" and its digits.
func ValidKB(s string) bool { return kbRE.MatchString(s) }

// ValidBuild reports whether s is a build of Windows with its revision,
// such as "10.0.20348.2113".
func ValidBuild(s string) bool { return buildRE.MatchString(s) }

// BuildAbove reports whether the build a is a later revision of the same
// Windows as b: the first three numbers are equal and the fourth is higher.
// It answers false for two builds of different Windows versions, which
// cannot be compared.
func BuildAbove(a, b string) bool {
	if !ValidBuild(a) || !ValidBuild(b) {
		return false
	}
	i, j := strings.LastIndexByte(a, '.'), strings.LastIndexByte(b, '.')
	if a[:i] != b[:j] {
		return false
	}
	x, _ := strconv.Atoi(a[i+1:])
	y, _ := strconv.Atoi(b[j+1:])
	return x > y
}

// WindowsUpdate is one security update Windows Update offers the host.
type WindowsUpdate struct {
	// ID and Revision name the update, as Windows Update does. An install
	// names both.
	ID       string
	Revision int
	Title    string
	// KBs are the KB articles of the update, each "KB" and its digits.
	// There is at least one.
	KBs []string
	// Severity is the rating of the Microsoft Security Response Center:
	// Critical, Important, Moderate or Low. Empty when the update carries
	// none.
	Severity string
	// Products are the products the update is for, as Windows names them.
	// Windows Server names none for its own cumulative update.
	Products []string
	// Reboot is true when the update says it may need a restart of the
	// host.
	Reboot bool
	// Uninstallable is true when Windows says the update can be taken out
	// again.
	Uninstallable bool
}

// WindowsScan is what one scan of a Windows host found.
type WindowsScan struct {
	// Build is the build of Windows and its revision. Empty when the host
	// did not name it.
	Build string
	// Reboot is true when Windows says the host must restart to finish an
	// update.
	Reboot bool
	// Updates are the pending security updates.
	Updates []WindowsUpdate
	// Others counts the pending updates that are not security updates the
	// agent installs: they are left to Windows and the operator.
	Others int
	// Unread counts the entries with a field that did not pass its check.
	Unread int
}

type wuaUpdate struct {
	ID            string   `json:"id"`
	Revision      int      `json:"revision"`
	Title         string   `json:"title"`
	KBs           []string `json:"kbs"`
	Severity      string   `json:"severity"`
	Classes       []string `json:"classes"`
	Products      []string `json:"products"`
	Type          int      `json:"type"`
	Hidden        bool     `json:"hidden"`
	BrowseOnly    bool     `json:"browse_only"`
	Action        int      `json:"action"`
	Reboot        int      `json:"reboot"`
	UserInput     bool     `json:"user_input"`
	PendingReboot bool     `json:"pending_reboot"`
	Uninstallable bool     `json:"uninstallable"`
}

type wuaScan struct {
	V              int         `json:"v"`
	Build          string      `json:"build"`
	RebootRequired bool        `json:"reboot_required"`
	Updates        []wuaUpdate `json:"updates"`
}

var (
	errWindowsShape = errors.New("the answer of Windows Update is not the document the agent's script prints")
	severities      = map[string]bool{"Critical": true, "Important": true, "Moderate": true, "Low": true}
)

// decodeWindows reads one document of the fixed shape: one JSON object with
// the fields of v and no other, and nothing after it.
func decodeWindows(out string, v any) error {
	if len(out) > maxWindowsOutput {
		return errWindowsShape
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(out)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errWindowsShape
	}
	if _, err := dec.Token(); err != io.EOF {
		return errWindowsShape
	}
	return nil
}

// plain reports whether s is text a case or a log may show: not empty, at
// most max bytes, valid UTF-8 and no control character.
func plain(s string, max int) bool {
	if s == "" || len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return false
		}
	}
	return true
}

// read checks every field of one entry and returns the update. kept is
// false for an update that is read but is not a security update the agent
// installs.
func (u wuaUpdate) read() (w WindowsUpdate, kept bool, err error) {
	id := strings.ToLower(u.ID)
	if !ValidUpdateID(id) || u.Revision < 1 || !ValidRevision(strconv.Itoa(u.Revision)) || !plain(u.Title, maxTitle) {
		return w, false, errWindowsShape
	}
	if len(u.KBs) > maxPerUpdate || len(u.Classes) > maxPerUpdate || len(u.Products) > maxPerUpdate {
		return w, false, errWindowsShape
	}
	w = WindowsUpdate{ID: id, Revision: u.Revision, Title: u.Title, Reboot: u.Reboot != 0, Uninstallable: u.Uninstallable}
	for _, kb := range u.KBs {
		if !kbDigitsRE.MatchString(kb) {
			return w, false, errWindowsShape
		}
		if !contains(w.KBs, "KB"+kb) {
			w.KBs = append(w.KBs, "KB"+kb)
		}
	}
	classes := map[string]bool{}
	for _, class := range u.Classes {
		class = strings.ToLower(class)
		if !ValidUpdateID(class) {
			return w, false, errWindowsShape
		}
		classes[class] = true
	}
	for _, product := range u.Products {
		if !plain(product, maxProduct) {
			return w, false, errWindowsShape
		}
		w.Products = append(w.Products, product)
	}
	if u.Severity != "" && !plain(u.Severity, 32) {
		return w, false, errWindowsShape
	}
	if severities[u.Severity] {
		w.Severity = u.Severity
	}

	switch {
	case u.Type != wuaSoftware, u.Hidden:
		// A driver, or an update the operator hid.
	case u.BrowseOnly, u.Action == wuaActionOptional, u.Action == wuaActionUninstall, u.Action == wuaActionDetect:
		// Optional, or not an install.
	case classes[classUpgrades], classes[classFeaturePacks], classes[classServicePacks], classes[classDrivers]:
		// A feature upgrade or a driver, whatever else it is filed under.
	case strings.Contains(u.Title, "Preview"):
		// A preview of next month's update.
	case u.UserInput:
		// It may ask a question nobody is there to answer.
	case u.PendingReboot:
		// Installed; it waits for the restart of the host.
	case len(w.KBs) == 0:
		// The agent cannot name the update. A product is not asked for:
		// Windows Server files its cumulative update under none.
	case classes[classSecurity], w.Severity != "":
		return w, true, nil
	}
	return w, false, nil
}

// ParseWindowsScan reads what the scan script printed. A document that is
// not of the fixed shape is an error and nothing of it is used. An entry
// with a field that does not pass its check is left out and counted.
func ParseWindowsScan(out string) (WindowsScan, error) {
	var doc wuaScan
	if err := decodeWindows(out, &doc); err != nil {
		return WindowsScan{}, err
	}
	if doc.V != 1 || len(doc.Updates) > maxWindowsListed {
		return WindowsScan{}, errWindowsShape
	}
	scan := WindowsScan{Reboot: doc.RebootRequired}
	if ValidBuild(doc.Build) {
		scan.Build = doc.Build
	}
	seen := map[string]bool{}
	for _, entry := range doc.Updates {
		u, kept, err := entry.read()
		switch {
		case err != nil:
			scan.Unread++
		case seen[u.ID]:
		case !kept:
			seen[u.ID] = true
			scan.Others++
		case len(scan.Updates) < MaxPackages:
			seen[u.ID] = true
			scan.Updates = append(scan.Updates, u)
		}
	}
	return scan, nil
}

// Packages returns the pending set in the form the security-updates case
// keeps: the name is the update id and the candidate its revision, which is
// what an install names; the source and the label are the first KB article,
// which is what the notifier is asked about and what a case shows; and the
// installed version is the build of Windows the host runs.
func (s WindowsScan) Packages() []Package {
	set := make([]Package, 0, len(s.Updates))
	for _, u := range s.Updates {
		set = append(set, Package{Name: u.ID, Source: u.KBs[0], Label: u.KBs[0], Installed: s.Build, Candidate: strconv.Itoa(u.Revision)})
	}
	return set
}

// WindowsState is what Windows says of a set of updates after an install or
// an uninstall of them.
type WindowsState struct {
	// Reboot is true when Windows says the host must restart.
	Reboot bool
	// Pending holds the ids of the set that Windows still offers.
	Pending map[string]bool
	// Last is the newest entry of the update history for each id of the
	// set that has one.
	Last map[string]WindowsOp
}

// WindowsOp is one entry of the update history.
type WindowsOp struct {
	Operation int
	// Done is true when Windows recorded the operation as succeeded.
	Done bool
}

type wuaState struct {
	V              int      `json:"v"`
	RebootRequired bool     `json:"reboot_required"`
	Pending        []string `json:"pending"`
	History        []struct {
		ID        string `json:"id"`
		Revision  int    `json:"revision"`
		Operation int    `json:"operation"`
		Result    int    `json:"result"`
	} `json:"history"`
}

// ParseWindowsState reads what the state script printed. The history is
// read newest first: the first entry of an id is the one kept.
func ParseWindowsState(out string) (WindowsState, error) {
	var doc wuaState
	if err := decodeWindows(out, &doc); err != nil {
		return WindowsState{}, err
	}
	if doc.V != 1 || len(doc.Pending) > maxWindowsListed || len(doc.History) > maxWindowsListed {
		return WindowsState{}, errWindowsShape
	}
	st := WindowsState{Reboot: doc.RebootRequired, Pending: map[string]bool{}, Last: map[string]WindowsOp{}}
	for _, id := range doc.Pending {
		if id = strings.ToLower(id); !ValidUpdateID(id) {
			return WindowsState{}, errWindowsShape
		}
		st.Pending[id] = true
	}
	for _, h := range doc.History {
		id := strings.ToLower(h.ID)
		if !ValidUpdateID(id) || h.Revision < 0 {
			return WindowsState{}, errWindowsShape
		}
		if _, ok := st.Last[id]; !ok {
			st.Last[id] = WindowsOp{Operation: h.Operation, Done: h.Result == wuaSucceeded || h.Result == wuaSucceededWithErrors}
		}
	}
	return st, nil
}

// Installed reports whether the update is installed as far as Windows says:
// the newest entry of its history is an install that succeeded, or Windows
// no longer offers it.
func (s WindowsState) Installed(id string) bool {
	if op, ok := s.Last[id]; ok && op.Operation == WindowsInstall && op.Done {
		return true
	}
	return !s.Pending[id]
}

// Uninstalled reports whether Windows recorded that the update was taken
// out again: the newest entry of its history is an uninstall that
// succeeded. Nothing else counts.
func (s WindowsState) Uninstalled(id string) bool {
	op, ok := s.Last[id]
	return ok && op.Operation == WindowsUninstall && op.Done
}
