//go:build !unix

package sitefs

// Opening a file does not wait here, and a link in the last element is
// caught by comparing the descriptor with what the name was.
const (
	openFlags = 0
	noFollow  = 0
)
