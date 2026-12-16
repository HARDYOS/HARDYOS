//go:build race

package docsign

// raceEnabled: built with -race (the worker can't limit its address space).
const raceEnabled = true
