//go:build !unix && !windows

package notify

import (
	"errors"
	"io"
)

func dial(socket string) (io.ReadWriteCloser, error) {
	return nil, errors.New("the agent socket needs Linux or Windows")
}
