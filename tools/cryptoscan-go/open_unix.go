//go:build unix

package main

import "syscall"

// O_NOFOLLOW: a symlink swapped in after the walk fails to open instead of
// being followed. O_NONBLOCK: a FIFO swapped in does not block the open; it
// is then rejected by the regular-file check.
const openFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
