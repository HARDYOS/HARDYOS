package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/hardyos/hardyos/daemon/internal/docsign"
	"github.com/hardyos/hardyos/daemon/internal/priv"
	"github.com/hardyos/hardyos/daemon/internal/store"
)

// More restored and refused CA certificates than one docsign.ack takes are
// acknowledged in chunks of at most docsign.MaxAck, each fingerprint once
// and without a refused entry's reason.
func TestDocsignStateAcksInChunks(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st := docsign.State{}
	for i := range 100 {
		st.RestoredCAs = append(st.RestoredCAs, fmt.Sprintf("%064x", i))
	}
	for i := range 60 {
		st.RejectedCAs = append(st.RejectedCAs, fmt.Sprintf("%064x (not a document signing CA)", 1000+i))
	}
	st.RejectedCAs = append(st.RejectedCAs, st.RestoredCAs[0]+" (twice)")
	var mu sync.Mutex
	var chunks [][]string
	ps := &priv.Server{AllowedUIDs: []uint32{uint32(os.Getuid())}}
	ps.Handle(priv.OpDocSignList, func(context.Context, json.RawMessage) (any, error) { return st, nil })
	ps.Handle(priv.OpDocSignAck, func(_ context.Context, raw json.RawMessage) (any, error) {
		var a priv.DocSignAckArgs
		_ = json.Unmarshal(raw, &a)
		if len(a.Fingerprints) > docsign.MaxAck {
			return nil, priv.Errorf(priv.CodeBadArgs, "bad arguments")
		}
		for _, f := range a.Fingerprints {
			if !docsign.IsFingerprint(f) {
				return nil, priv.Errorf(priv.CodeBadArgs, "bad arguments")
			}
		}
		mu.Lock()
		chunks = append(chunks, a.Fingerprints)
		mu.Unlock()
		return struct{}{}, nil
	})
	sock := filepath.Join(t.TempDir(), "priv.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = ps.Serve(ctx, ln) }()
	s := New(Config{DB: db, Priv: priv.NewClient(sock), Insecure: true})
	if _, err := s.docsignState(ctx); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, c := range chunks {
		if len(c) > docsign.MaxAck {
			t.Fatalf("a chunk of %d", len(c))
		}
		for _, f := range c {
			if seen[f] {
				t.Fatalf("%s acknowledged twice", f)
			}
			seen[f] = true
		}
	}
	if len(chunks) != 2 || len(seen) != 160 {
		t.Fatalf("%d chunks, %d fingerprints", len(chunks), len(seen))
	}
}
