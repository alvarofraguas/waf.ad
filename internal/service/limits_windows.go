//go:build windows

package service

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// jobCPURate is JOBOBJECT_CPU_RATE_CONTROL_INFORMATION with the CpuRate
// member of its union.
type jobCPURate struct {
	ControlFlags uint32
	CPURate      uint32
}

const (
	jobCPURateEnable  = 0x1 // JOB_OBJECT_CPU_RATE_CONTROL_ENABLE
	jobCPURateHardCap = 0x4 // JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP
)

// applyLimits makes a job object with the caps and puts this process in it.
// The job has no name, so no other process can open it, and its handle is
// kept until the process ends. A process stays in its job for life.
func applyLimits(l Limits) error {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return fmt.Errorf("job object: %w", err)
	}
	if l.MemoryMax != 0 {
		var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
		info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY
		info.ProcessMemoryLimit = uintptr(l.MemoryMax)
		if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
			uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
			windows.CloseHandle(job)
			return fmt.Errorf("job object memory cap: %w", err)
		}
	}
	if l.CPUPercent != 0 {
		rate := jobCPURate{ControlFlags: jobCPURateEnable | jobCPURateHardCap, CPURate: cpuRate(l.CPUPercent, runtime.NumCPU())}
		if _, err := windows.SetInformationJobObject(job, windows.JobObjectCpuRateControlInformation,
			uintptr(unsafe.Pointer(&rate)), uint32(unsafe.Sizeof(rate))); err != nil {
			windows.CloseHandle(job)
			return fmt.Errorf("job object CPU cap: %w", err)
		}
	}
	if err := windows.AssignProcessToJobObject(job, windows.CurrentProcess()); err != nil {
		windows.CloseHandle(job)
		return fmt.Errorf("job object: this process could not be put in it: %w", err)
	}
	return nil
}
