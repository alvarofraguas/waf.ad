//go:build !unix && !windows

package frontdoor

import "errors"

// MapShared is not available on this platform.
func MapShared(path string, size int) ([]byte, func() error, error) {
	return nil, nil, errors.New("frontdoor: shared memory is not supported on this platform")
}
