package main

import (
	"os"
	"syscall"
)

// maxLogSize is how large the daemon's log file may grow before it is set
// aside as summon.log.1, replacing the previous one.
const maxLogSize = 10 << 20

// rotateStderr keeps the log file that stderr is attached to from growing
// without limit. launchd on macOS appends the daemon's stderr to a file and
// never trims it. Under systemd stderr is the journal, which looks after
// itself, and this does nothing.
func rotateStderr(path string, limit int64) { rotateFD(int(os.Stderr.Fd()), path, limit) }

// rotateFD does the work of rotateStderr for any descriptor: if fd is open on
// the file at path and that file is larger than limit, the file is renamed to
// path.1 and fd is pointed at a new, empty file at path. Everything that
// writes to fd afterwards, including a crash report from the Go runtime,
// lands in the new file.
func rotateFD(fd int, path string, limit int64) (rotated bool) {
	var open, named syscall.Stat_t
	if syscall.Fstat(fd, &open) != nil || open.Mode&syscall.S_IFMT != syscall.S_IFREG || open.Size <= limit {
		return false
	}
	if syscall.Stat(path, &named) != nil || named.Dev != open.Dev || named.Ino != open.Ino {
		return false // fd is some other file; leave it alone
	}
	if err := os.Rename(path, path+".1"); err != nil {
		return false
	}
	fresh, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		os.Rename(path+".1", path) // keep logging to the old file
		return false
	}
	defer fresh.Close()
	return dup(int(fresh.Fd()), fd) == nil
}
