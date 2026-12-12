package cases

// State is a case state (SPEC.md section 15).
type State string

const (
	Watching   State = "watching"
	Open       State = "open"
	Containing State = "containing"
	Contained  State = "contained"
	Held       State = "held"
	NeedsHelp  State = "needs_help"
	Patching   State = "patching"
	Resolved   State = "resolved"
)

// States returns every case state in spec order.
func States() []State {
	return []State{Watching, Open, Containing, Contained, Held, NeedsHelp, Patching, Resolved}
}

// ValidState reports whether s is a state the spec defines.
func ValidState(s State) bool {
	for _, x := range States() {
		if x == s {
			return true
		}
	}
	return false
}

// Cause is the typed reason for a transition. It is the "When" column of the
// transition table. A cause is produced by code that observed the condition;
// it is never parsed out of evidence text.
type Cause string

const (
	// CauseSecondSignal: the second signal arrived for a watching case.
	CauseSecondSignal Cause = "second_signal"
	// CauseOperatorAcknowledged: an authenticated operator button
	// acknowledged the case.
	CauseOperatorAcknowledged Cause = "operator_acknowledged"
	// CauseActionSucceeded: the action in flight succeeded.
	CauseActionSucceeded Cause = "action_succeeded"
	// CauseServiceHeld: the action in flight was hold_service and the unit
	// is stopped.
	CauseServiceHeld Cause = "service_held"
	// CauseCommandFailed: the command for the action failed.
	CauseCommandFailed Cause = "command_failed"
	// CauseTimedActionEnded: a timed action ran out on its own clock.
	CauseTimedActionEnded Cause = "timed_action_ended"
	// CauseReleaseTrue: a release became true and the unit started.
	CauseReleaseTrue Cause = "release_true_unit_started"
	// CauseVersionMatched: the installed version matches the snapshot and
	// no restart is pending.
	CauseVersionMatched Cause = "version_matched_no_restart"
	// CauseOperatorActed: an operator acted on a needs_help case.
	CauseOperatorActed Cause = "operator_acted"
	// CauseConditionCleared: the agent observed that the condition a
	// needs_help case reported no longer holds (the feed is back, the pack
	// entry is usable, the front door is in the request path again). It is
	// an observation, never a clock.
	CauseConditionCleared Cause = "condition_cleared"
)

// Transition is one row of the transition table.
type Transition struct {
	From  State
	To    State
	Cause Cause
}

// table is SPEC.md section 15, one row per (from, to, when). The last spec
// row, "needs_help -> any: an operator acts", is expanded in init.
//
// Two things are deliberately absent. A watching case with no second signal
// closes silently (Book.CloseSilently) and reaches no state. And nothing
// leaves needs_help or patching because time passed: the only causes out of
// those states are an operator, a version match, and, for needs_help alone,
// the agent observing that the reported condition cleared.
var table = []Transition{
	{Watching, Open, CauseSecondSignal},
	{Watching, Containing, CauseSecondSignal},
	{Open, Resolved, CauseOperatorAcknowledged},
	{Containing, Contained, CauseActionSucceeded},
	{Containing, Held, CauseServiceHeld},
	{Containing, NeedsHelp, CauseCommandFailed},
	{Contained, Resolved, CauseTimedActionEnded},
	{Contained, Resolved, CauseOperatorAcknowledged},
	{Held, Resolved, CauseReleaseTrue},
	{Patching, Resolved, CauseVersionMatched},
	{Patching, Resolved, CauseOperatorAcknowledged},
	{NeedsHelp, Resolved, CauseConditionCleared},
}

func init() {
	for _, to := range States() {
		if to != NeedsHelp {
			table = append(table, Transition{NeedsHelp, to, CauseOperatorActed})
		}
	}
}

// Table returns a copy of the full transition table.
func Table() []Transition {
	return append([]Transition(nil), table...)
}

// Allowed reports whether the table has the row (from, to, cause).
func Allowed(from, to State, cause Cause) bool {
	for _, t := range table {
		if t.From == from && t.To == to && t.Cause == cause {
			return true
		}
	}
	return false
}

// initial lists the states a case may be created in. contained, held and
// resolved are only ever reached through the table.
func initial(s State) bool {
	switch s {
	case Watching, Open, Containing, NeedsHelp, Patching:
		return true
	}
	return false
}
