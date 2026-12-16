package api

import (
	"os"
	"testing"

	"github.com/hardyos/hardyos/daemon/internal/docsign"
)

// TestMain lets this test binary be the PDF worker (decision 599): the API
// starts it for every PDF it parses.
func TestMain(m *testing.M) {
	docsign.RunWorkerIfAsked()
	os.Exit(m.Run())
}
