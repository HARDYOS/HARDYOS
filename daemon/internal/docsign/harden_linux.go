//go:build linux

package docsign

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// hardenSelf drops every capability (effective, permitted, inheritable and
// ambient; the bounding set stays, moot under no_new_privs. hardyd keeps CAP_NET_BIND_SERVICE for
// its ports; the worker needs none) and the right to gain privileges, on
// every thread, and checks the result: it fails closed. The single-thread
// fallback is taken only where the runtime can't reach all threads
// (ENOTSUP: a cgo build, such as the race detector's); the worker locks its
// main goroutine to the main thread for that. A failed oom_score_adj write
// is a warning (returned separately): raising one's own score is always
// allowed, so it only fails where /proc is unusual, and the limits above
// still hold.
//
// A binary built without cgo (CGO_ENABLED=0, how hardyd ships) always has
// the all-threads path, so there the fallback is refused: ENOTSUP would
// mean something is wrong, and the worker fails closed.
func hardenSelf() (warning string, err error) {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var empty [2]unix.CapUserData
	allThreads := true
	if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&empty[0])), 0); e != 0 {
		if e != syscall.ENOTSUP {
			return "", fmt.Errorf("dropping capabilities: %w", e)
		}
		if !cgoEnabled {
			return "", errors.New("dropping capabilities: the runtime can't reach every thread in a build without cgo")
		}
		allThreads = false
		if err := unix.Capset(&hdr, &empty[0]); err != nil {
			return "", fmt.Errorf("dropping capabilities: %w", err)
		}
	}
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil && !errors.Is(err, unix.EINVAL) {
		return "", fmt.Errorf("clearing ambient capabilities: %w", err)
	}
	var got [2]unix.CapUserData
	if err := unix.Capget(&hdr, &got[0]); err != nil {
		return "", fmt.Errorf("reading capabilities: %w", err)
	}
	for _, d := range got {
		if d.Effective != 0 || d.Permitted != 0 || d.Inheritable != 0 {
			return "", errors.New("capabilities are still there after dropping them")
		}
	}
	if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); e != 0 {
		if e != syscall.ENOTSUP {
			return "", fmt.Errorf("no_new_privs: %w", e)
		}
		if !cgoEnabled {
			return "", errors.New("no_new_privs: the runtime can't reach every thread in a build without cgo")
		}
		allThreads = false
		if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
			return "", fmt.Errorf("no_new_privs: %w", err)
		}
	}
	if v, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0); err != nil || v != 1 {
		return "", errors.New("no_new_privs isn't set")
	}
	hardenedAllThreads = allThreads
	if err := os.WriteFile("/proc/self/oom_score_adj", []byte("1000"), 0); err != nil {
		return "setting oom_score_adj: " + err.Error(), nil
	}
	return "", nil
}

// hardenedAllThreads: hardenSelf reached every thread at once (the probe
// reports it).
var hardenedAllThreads bool
