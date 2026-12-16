//go:build !cgo

package docsign

// cgoEnabled: built without cgo (CGO_ENABLED=0, how hardyd ships): every
// thread is the runtime's, so hardening always reaches all of them.
const cgoEnabled = false
