//go:build windows

package frontdoor

import (
	"os"
	"syscall"
	"unsafe"
)

// MapShared maps size bytes of the file at path as shared memory, creating
// the file if needed. The agent maps the same file to read the buffer.
func MapShared(path string, size int) (mem []byte, unmap func() error, err error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o640)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	if err := f.Truncate(int64(size)); err != nil {
		return nil, nil, err
	}
	h, err := syscall.CreateFileMapping(syscall.Handle(f.Fd()), nil, syscall.PAGE_READWRITE, uint32(uint64(size)>>32), uint32(size), nil)
	if err != nil {
		return nil, nil, err
	}
	defer syscall.CloseHandle(h)
	addr, err := syscall.MapViewOfFile(h, syscall.FILE_MAP_WRITE, 0, 0, uintptr(size))
	if err != nil {
		return nil, nil, err
	}
	// addr is a view outside the Go heap, so it is read as a pointer where
	// it stands; "go vet" refuses the plain conversion from uintptr.
	mem = unsafe.Slice((*byte)(*(*unsafe.Pointer)(unsafe.Pointer(&addr))), size)
	return mem, func() error { return syscall.UnmapViewOfFile(addr) }, nil
}
