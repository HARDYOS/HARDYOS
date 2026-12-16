//go:build !linux

package docsign

import "errors"

func hardenSelf() (string, error) { return "", errors.New("the PDF worker runs only on Linux") }

var hardenedAllThreads bool
