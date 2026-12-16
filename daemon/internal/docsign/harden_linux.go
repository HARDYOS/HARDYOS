//go:build linux

package docsign

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// hardenSelf drops what the worker could inherit: ambient capabilities,
// gaining privileges through exec (on every thread when the runtime can,
// else this one), and makes it the kernel's first choice when memory runs
// out. Denying network and file access with seccomp or Landlock is a
// follow-up: both apply per thread, and Go's other threads would stay open.
func hardenSelf() {
	if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0); e != 0 {
		_ = unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0)
	}
	if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); e != 0 {
		_ = unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
	}
	_ = os.WriteFile("/proc/self/oom_score_adj", []byte("1000"), 0)
}
