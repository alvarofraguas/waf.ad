//go:build !unix && !windows

package agent

func holdFile(string) (string, error) { return "", nil }

func releaseHeld(string, *containment) error { return nil }
