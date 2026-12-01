//go:build !unix

package main

// No O_NOFOLLOW off unix; the walk's own symlink check still applies.
const openFlags = 0
