package priv

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hardyos/hardyos/daemon/internal/docsign"
)

// docsign.ack takes at most docsign.MaxAck SHA-256 fingerprints, each 64
// lower-case hex digits.
func TestDocSignAckChecksArguments(t *testing.T) {
	s := &Server{AllowedUIDs: []uint32{uint32(os.Getuid())}}
	RegisterDocSign(s, &docsign.Authority{Dir: filepath.Join(t.TempDir(), "docsign"), KeyBits: 2048})
	c := NewClient(startServer(t, s))
	ctx := context.Background()
	fp := strings.Repeat("ab", 32)
	if err := c.Call(ctx, OpDocSignAck, DocSignAckArgs{Fingerprints: []string{fp}}, nil); err != nil {
		t.Fatalf("one fingerprint: %v", err)
	}
	many := make([]string, docsign.MaxAck)
	for i := range many {
		many[i] = fp
	}
	if err := c.Call(ctx, OpDocSignAck, DocSignAckArgs{Fingerprints: many}, nil); err != nil {
		t.Fatalf("%d fingerprints: %v", len(many), err)
	}
	for _, bad := range [][]string{
		append(many, fp),
		{fp + " (not a document signing CA)"},
		{strings.ToUpper(fp)},
		{"../state.json"},
		{""},
	} {
		var pe *Error
		if err := c.Call(ctx, OpDocSignAck, DocSignAckArgs{Fingerprints: bad}, nil); !errors.As(err, &pe) || pe.Code != CodeBadArgs {
			t.Fatalf("%d entries (%.20q) = %v", len(bad), bad[0], err)
		}
	}
}
