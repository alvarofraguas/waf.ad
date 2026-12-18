// Package telemetry is the root of the packages that make, carry and check
// what a host sends when its telemetry setting is 2 (SPEC.md section 6.11):
//
//	shape   the shape of a request value, and the check that a shape is one
//	        the reducer makes
//	batch   the records and the usage record, written and read strictly,
//	        and padded
//	seal    the sealing of a padded message to the project's public key
//	check   which patterns of a rule part a value matches, with the front
//	        door's matcher (package rulematch)
//
// Beside them, rulematch/autorules holds what a maker and a checker of an
// automated rules update share with a host: its limits, the rule of an id
// and the sum of a pattern.
//
// They are public packages and import nothing under internal/, so a program
// outside this module reads what a host wrote with the code that wrote it.
package telemetry
