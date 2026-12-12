//go:build !windows

package service

// The unit file sets the caps where systemd starts the program; the program
// does nothing itself.
func applyLimits(Limits) error { return nil }
