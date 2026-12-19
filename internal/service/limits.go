package service

import (
	"fmt"
	"os"
	"runtime/debug"
	"strconv"
)

// The resource caps of SPEC.md section 16. On Linux the unit sets them
// (MemoryMax, CPUQuota) and systemd holds the program to them. A Windows
// service has no such setting, so there the program puts itself in a job
// object at its start: the installer writes the two values below to the
// service's own environment (the Environment value of its registry key),
// which only an administrator can change, and a process cannot leave its
// job.
//
// A front door that asks for memory past the cap is refused it, the Go
// runtime ends the process, and the service manager starts it again (the
// installer sets the restart action); NAME.crash beside the log says "out of
// memory". The CPU cap is a hard cap: the process is held to its share and
// keeps running.
const (
	// EnvMemoryMax is the cap on committed memory, in bytes.
	EnvMemoryMax = "WEA_MEMORY_MAX"
	// EnvCPUQuota is the CPU cap as a percentage of one processor: 50 is
	// half of one core, 200 is two cores.
	EnvCPUQuota = "WEA_CPU_QUOTA"

	minMemoryMax = 32 << 20
	maxCPUQuota  = 100 * 1024
)

// Limits are the caps asked for. A zero field is no cap.
type Limits struct {
	MemoryMax  uint64
	CPUPercent uint32
}

// ParseLimits reads the caps from the environment. A value that is not a
// plain number in range is an error, never "no cap".
func ParseLimits(getenv func(string) string) (Limits, error) {
	var l Limits
	if text := getenv(EnvMemoryMax); text != "" {
		n, err := strconv.ParseUint(text, 10, 64)
		if err != nil || n < minMemoryMax || strconv.FormatUint(n, 10) != text {
			return Limits{}, fmt.Errorf("%s=%q is not a number of bytes from %d", EnvMemoryMax, text, minMemoryMax)
		}
		l.MemoryMax = n
	}
	if text := getenv(EnvCPUQuota); text != "" {
		n, err := strconv.ParseUint(text, 10, 32)
		if err != nil || n < 1 || n > maxCPUQuota || strconv.FormatUint(n, 10) != text {
			return Limits{}, fmt.Errorf("%s=%q is not a percentage of one processor from 1", EnvCPUQuota, text)
		}
		l.CPUPercent = uint32(n)
	}
	return l, nil
}

// cpuRate is the job object's rate for a percentage of one processor: the
// share of all processors' time, in hundredths of a percent, from 1 to
// 10000.
func cpuRate(percent uint32, processors int) uint32 {
	if processors < 1 {
		processors = 1
	}
	rate := uint64(percent) * 100 / uint64(processors)
	if rate < 1 {
		rate = 1
	}
	if rate > 10000 {
		rate = 10000
	}
	return uint32(rate)
}

// limitSelf applies the caps the environment asks for and returns what was
// applied. An error means a cap was asked for and is not in force.
func limitSelf() (Limits, error) {
	l, err := ParseLimits(os.Getenv)
	if err != nil || l == (Limits{}) {
		return Limits{}, err
	}
	if err := applyLimits(l); err != nil {
		return Limits{}, err
	}
	// Keep the Go garbage collector below the hard memory cap so bursts
	// trigger collection rather than hitting the process limit.
	if l.MemoryMax != 0 && os.Getenv("GOMEMLIMIT") == "" {
		if soft := int64(l.MemoryMax * 4 / 5); soft > 0 {
			debug.SetMemoryLimit(soft)
		}
	}
	return l, nil
}
