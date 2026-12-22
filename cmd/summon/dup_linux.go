package main

import "golang.org/x/sys/unix"

// dup makes newfd refer to the same open file as oldfd.
func dup(oldfd, newfd int) error { return unix.Dup3(oldfd, newfd, 0) }
