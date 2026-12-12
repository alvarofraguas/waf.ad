//go:build unix

package sitefs

import "syscall"

// openFlags keep an open from waiting: a FIFO with no writer opens at once
// and is then seen for what it is on the descriptor.
const openFlags = syscall.O_NONBLOCK

// noFollow refuses a link in the last element. os.Root does that itself.
const noFollow = syscall.O_NOFOLLOW
