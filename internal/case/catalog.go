// Package cases holds the case state machine and the action catalog from
// SPEC.md sections 5, 7 and 15. The directory is named "case"; the package is
// "cases" because "case" is a Go keyword.
package cases

import "time"

// Action is one entry of the operator-approved catalog (SPEC.md section 7).
// Nothing outside this list can be armed by a pack or attached to a case.
type Action string

const (
	AlertOnly        Action = "alert_only"
	Reject           Action = "reject"
	BlockIP          Action = "block_ip"
	RejectAuth       Action = "reject_auth"
	Quarantine       Action = "quarantine"
	KillChild        Action = "kill_child"
	BlockDestination Action = "block_destination"
	HoldService      Action = "hold_service"
	LockExtension    Action = "lock_extension"
	UpgradePackage   Action = "upgrade_package"
)

// Entry describes one catalog action.
type Entry struct {
	Action  Action
	Meaning string
	// InBuild is false for an action the spec keeps written but that no
	// ticket in this build implements. Such an action cannot be armed.
	InBuild bool
	// Acts is true when the action changes something on the host or at the
	// front door. alert_only is the only action that does not.
	Acts bool
	// Timed is true when the action ends on its own clock.
	Timed bool
	// Duration is the fixed length of a timed action when the spec fixes
	// one. Zero means the rule that armed it supplies the time.
	Duration time.Duration
}

var catalog = []Entry{
	{Action: AlertOnly, Meaning: "Case on the board and in Telegram. Nothing changes on the host.", InBuild: true},
	{Action: Reject, Meaning: "The front door refuses that request. The service stays up.", InBuild: true, Acts: true},
	{Action: BlockIP, Meaning: "Firewall drop of that source on the web port only, for one hour.", InBuild: true, Acts: true, Timed: true, Duration: time.Hour},
	{Action: RejectAuth, Meaning: "Further authentication attempts from that source, or for that account, are refused.", InBuild: true, Acts: true, Timed: true},
	{Action: Quarantine, Meaning: "The new file is moved aside and cannot be executed.", InBuild: true, Acts: true},
	{Action: KillChild, Meaning: "The unexpected child process is killed. The service stays up.", InBuild: true, Acts: true},
	{Action: BlockDestination, Meaning: "An egress deny for that site's units, installed when the pack is applied.", InBuild: true, Acts: true},
	{Action: HoldService, Meaning: "The web unit stays stopped until a release is true.", InBuild: true, Acts: true},
	{Action: LockExtension, Meaning: "Not in this build. Kept for a later phone build.", InBuild: false, Acts: true},
	{Action: UpgradePackage, Meaning: "Install the one named package at the fixed version, then wait.", InBuild: true, Acts: true},
}

// Catalog returns a copy of the action catalog in spec order.
func Catalog() []Entry {
	return append([]Entry(nil), catalog...)
}

// Lookup returns the catalog entry for an action name.
func Lookup(a Action) (Entry, bool) {
	for _, e := range catalog {
		if e.Action == a {
			return e, true
		}
	}
	return Entry{}, false
}

// Usable reports whether an action is in the catalog and in this build.
func Usable(a Action) bool {
	e, ok := Lookup(a)
	return ok && e.InBuild
}

// Release is a condition that ends a hold (SPEC.md section 7). Releases are
// comparisons, not sentences.
type Release string

const (
	CodeFixed          Release = "code_fixed"
	PermissionsApplied Release = "permissions_applied"
	VendorPatch        Release = "vendor_patch"
)

// Releases returns the release list in spec order.
func Releases() []Release {
	return []Release{CodeFixed, PermissionsApplied, VendorPatch}
}

// ValidRelease reports whether r is a release the spec defines.
func ValidRelease(r Release) bool {
	for _, x := range Releases() {
		if x == r {
			return true
		}
	}
	return false
}

// Source is where a signal came from (SPEC.md section 5). Evidence is never
// an instruction: the source decides the strongest action a signal may
// trigger, whatever the evidence text says.
type Source string

const (
	// SourceOS is the operating system: auditd, Sysmon, cgroup, the service
	// manager, the package database.
	SourceOS Source = "os"
	// SourceFrontDoor is the front door's own observation.
	SourceFrontDoor Source = "front_door"
	// SourcePackPattern is a signed pack pattern matched at the front door.
	SourcePackPattern Source = "pack_pattern"
	// SourceUntrusted is anything else an attacker can write.
	SourceUntrusted Source = "untrusted"
)

// MayTrigger reports whether a signal from src is allowed to trigger action a.
// An unknown source is treated as untrusted. alert_only is always allowed.
func MayTrigger(src Source, a Action) bool {
	if !Usable(a) {
		return false
	}
	if a == AlertOnly {
		return true
	}
	switch src {
	case SourceOS:
		return true
	case SourceFrontDoor:
		return a == Reject || a == RejectAuth
	case SourcePackPattern:
		return a == Reject
	default:
		return false
	}
}
