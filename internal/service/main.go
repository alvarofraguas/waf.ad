package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
)

// What Faults can name.
const (
	// FaultNoLog: the program runs as a service and its log file could not
	// be opened, so its messages are kept nowhere.
	FaultNoLog = "log_not_open"
	// FaultNoCaps: a resource cap was asked for and is not in force.
	FaultNoCaps = "caps_not_in_force"
)

var faults struct {
	mu   sync.Mutex
	list []string
}

func noteFault(name string) {
	faults.mu.Lock()
	defer faults.mu.Unlock()
	for _, have := range faults.list {
		if have == name {
			return
		}
	}
	faults.list = append(faults.list, name)
}

// Faults names what Main could not put in place for this process and ran
// without: values of the closed list above, in the order they were met. A
// program that reports its own state (a heartbeat, a status file) can pass
// them on, so a service that runs without its log or its caps is seen from
// outside the host.
func Faults() []string {
	faults.mu.Lock()
	defer faults.mu.Unlock()
	return append([]string(nil), faults.list...)
}

// LogFlag is the one option Main reads itself. It comes first on the command
// line, before the program's own arguments:
//
//	frontdoor.exe -log-file C:\ProgramData\wea\logs\wea-frontdoor-80\frontdoor.log -listen :80 ...
const LogFlag = "-log-file"

// Body is the program. ctx ends when the service manager asks for a stop;
// outside a service it never ends by itself. reload receives a value when
// the service manager passes on "sc control NAME paramchange"; outside a
// service nothing arrives. What Body returns is the exit status.
type Body func(ctx context.Context, args []string, stderr io.Writer, reload <-chan struct{}) int

// SplitLog takes a leading -log-file PATH (or -log-file=PATH) off args.
func SplitLog(args []string) (path string, rest []string, err error) {
	if len(args) == 0 {
		return "", args, nil
	}
	first := args[0]
	if strings.HasPrefix(first, "--") {
		first = first[1:] // --log-file is -log-file, as package flag reads it
	}
	switch {
	case first == LogFlag:
		if len(args) < 2 || args[1] == "" {
			return "", nil, errors.New(LogFlag + " needs a file")
		}
		return args[1], args[2:], nil
	case strings.HasPrefix(first, LogFlag+"="):
		if path = strings.TrimPrefix(first, LogFlag+"="); path == "" {
			return "", nil, errors.New(LogFlag + " needs a file")
		}
		return path, args[1:], nil
	}
	return "", args, nil
}

// Main runs body as the program name: under the service control manager when
// Windows started this process as a service, directly otherwise.
//
// With a leading -log-file PATH everything body writes to stderr also goes,
// one timed line at a time, to the capped log at PATH. A service has no
// standard error, so there the file is the only copy; a service started
// without the option keeps no messages.
func Main(name string, args []string, stderr io.Writer, body Body) int {
	path, rest, err := SplitLog(args)
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", name, err)
		return 2
	}
	hosted := isService()
	out := stderr
	if hosted {
		out = io.Discard
	}
	if path != "" {
		log, err := OpenLog(path, DefaultLogCap)
		switch {
		case err == nil:
			defer log.Close()
			if hosted {
				keepCrash(path, log)
				out = Stamp(log)
			} else {
				out = Tee(stderr, Stamp(log))
			}
		case hosted:
			// The program is not kept down for its log.
			noteFault(FaultNoLog)
		default:
			fmt.Fprintf(stderr, "%s: the log file cannot be opened: %v\n", name, err)
			return 1
		}
	}
	// The caps of SPEC.md section 16 (limits.go). A cap that was asked for
	// and cannot be put in force is written down and the program runs: the
	// site is not taken away for it.
	if l, err := limitSelf(); err != nil {
		noteFault(FaultNoCaps)
		fmt.Fprintf(out, "%s: the resource caps are NOT in force: %v\n", name, err)
	} else if l != (Limits{}) && hosted {
		fmt.Fprintf(out, "%s: resource caps in force: memory %d bytes, CPU %d%% of one processor (0 is no cap)\n", name, l.MemoryMax, l.CPUPercent)
	}
	if hosted {
		return runService(name, rest, out, body)
	}
	return body(context.Background(), rest, out, nil)
}
