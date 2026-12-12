//go:build windows

package service

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

// stopWait is how long the program is given to end after a stop request
// before the service reports itself stopped anyway.
const stopWait = 8 * time.Second

// maxCrash is how much of the last run's crash output is copied to the log.
const maxCrash = 64 << 10

func isService() bool {
	hosted, err := svc.IsWindowsService()
	return err == nil && hosted
}

// keepCrash gives the Go runtime a file for what it prints when the program
// dies (a panic, a fatal error): a service has no standard error, so that
// text would be lost. The file is PATH.crash beside the log. What the last
// run left there is copied to the log first and the file is emptied, so it
// never holds more than one run's output. Only the end of the file is
// read: a run that wrote a great deal before it died costs the next start
// no more memory than maxCrash.
func keepCrash(logPath string, log io.Writer) {
	path := logPath + ".crash"
	if data, err := tailOf(path, maxCrash); err == nil && len(data) > 0 {
		fmt.Fprintf(Stamp(log), "service: the previous run ended with this output:\n%s\n", data)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return
	}
	// The runtime asks for the standard error handle each time it writes.
	// The file stays open for the life of the process.
	if windows.SetStdHandle(windows.STD_ERROR_HANDLE, windows.Handle(f.Fd())) == nil {
		os.Stderr = f
	}
}

type handler struct {
	args   []string
	stderr io.Writer
	body   Body
}

// Execute is the service. It reports "running" as soon as the program is
// started: readiness is the front door's health listener and the agent's
// status file, not the service state.
//
// A program that ends without a stop request has failed, whatever status it
// returned. The process then exits without reporting "stopped", which is
// what makes the service manager run the recovery actions the installer set
// (restart after one second, without a limit).
func (h *handler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown | svc.AcceptParamChange
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reload := make(chan struct{}, 1)
	done := make(chan int, 1)
	go func() { done <- h.body(ctx, h.args, h.stderr, reload) }()
	status <- svc.Status{State: svc.Running, Accepts: accepted}
	for {
		select {
		case code := <-done:
			fmt.Fprintf(h.stderr, "service: the program ended by itself with status %d; the service manager starts it again\n", code)
			if code == 0 {
				code = 1
			}
			os.Exit(code)
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				status <- request.CurrentStatus
			case svc.ParamChange:
				select {
				case reload <- struct{}{}:
				default: // one is already waiting
				}
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: uint32(stopWait / time.Millisecond)}
				cancel()
				select {
				case <-done:
				case <-time.After(stopWait):
					fmt.Fprintln(h.stderr, "service: the program did not end in time after the stop request")
				}
				return false, 0
			}
		}
	}
}

func runService(name string, args []string, stderr io.Writer, body Body) int {
	// A service has no console. A write to the missing standard output
	// must not be an error that stops a writer chain.
	if null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0); err == nil {
		os.Stdout = null
	}
	if err := svc.Run(name, &handler{args: args, stderr: stderr, body: body}); err != nil {
		fmt.Fprintf(stderr, "service: %v\n", err)
		return 1
	}
	return 0
}
