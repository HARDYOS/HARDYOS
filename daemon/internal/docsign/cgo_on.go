//go:build cgo

package docsign

// cgoEnabled: built with cgo, where the runtime may not reach threads it
// didn't start (AllThreadsSyscall answers ENOTSUP).
const cgoEnabled = true
