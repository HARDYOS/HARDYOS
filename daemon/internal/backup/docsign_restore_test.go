package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/docsign"
	"github.com/hardyos/hardyos/daemon/internal/docsign/docsigntest"
)

// A backup with keys keeps the document signing CA's certificates and its
// certificate list, never a key (decision 599 as amended). After a restore
// on a reinstalled server the old signatures are this server's again, and
// a fresh CA (made by root, never from a backup) signs from then on.
func TestDocSignCARestored(t *testing.T) {
	r, _, root := newRoot(t)
	ctx := context.Background()
	auth := &docsign.Authority{Dir: filepath.Join(root, DocSignDir), KeyBits: 2048}
	id := docsign.Identity{UserID: 3, Username: "cade", DisplayName: "Cade", Server: "nas"}
	signed := signFor(t, auth, id)

	files, err := r.Collect(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range files {
		got[f.Path] = true
		if strings.HasPrefix(f.Path, DocSignDir) && (bytes.Contains(f.Data, []byte("PRIVATE KEY")) || strings.HasSuffix(f.Path, ".key") || strings.Contains(f.Path, "key-")) {
			t.Fatalf("a key went into the backup: %s", f.Path)
		}
	}
	for _, p := range []string{DocSignRestoredCACert, DocSignRestoredState} {
		if !got[p] {
			t.Fatalf("%s isn't in the backup", p)
		}
	}
	nokeys, _ := r.Collect(ctx, false)
	for _, f := range nokeys {
		if strings.HasPrefix(f.Path, DocSignDir) {
			t.Fatal("document signing files in a backup without keys")
		}
	}
	c := sample()
	c.Files = files
	b, err := Pack(c, "backup-password")
	if err != nil {
		t.Fatal(err)
	}

	// A fresh install: no CA yet. Restore the backup there.
	r2, _, root2 := newRoot(t)
	un, err := Unpack(b, "backup-password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r2.StageContents(un); err != nil {
		t.Fatal(err)
	}
	if res := r2.ApplyPending(ctx); res == nil || !res.OK || len(res.Notes) > 1 {
		t.Fatalf("restore = %+v", res)
	}
	dir2 := filepath.Join(root2, DocSignDir)
	for _, d := range []string{dir2, filepath.Join(dir2, "restored")} {
		if fi, err := os.Stat(d); err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("restored folder %s: %v %v", d, fi, err)
		}
	}
	auth2 := &docsign.Authority{Dir: dir2, KeyBits: 2048}
	st, err := auth2.List()
	if err != nil {
		t.Fatal(err)
	}
	if st.CAPEM != "" || len(st.Roots()) != 1 {
		t.Fatalf("after restore: current CA %q, roots %d", st.CAPEM, len(st.Roots()))
	}
	v, err := docsign.Verify(signed, st.Roots(), st.Revoked())
	if err != nil || !v.Trusted || v.Signatures[0].Trust != docsign.TrustThisServer {
		t.Fatalf("after restore = %+v %v", v, err)
	}
	// Signing goes on with a new CA and certificate; both CAs count.
	again := signFor(t, auth2, id)
	st, _ = auth2.List()
	for _, pdf := range [][]byte{signed, again} {
		if v, _ := docsign.Verify(pdf, st.Roots(), st.Revoked()); !v.Trusted {
			t.Fatalf("signature = %+v", v.Signatures[0])
		}
	}
	if _, err := os.Stat(filepath.Join(dir2, "ca.key")); err != nil {
		t.Fatal("no fresh CA key was made")
	}
}

func signFor(t *testing.T, a *docsign.Authority, id docsign.Identity) []byte {
	t.Helper()
	res, err := a.Cert(id, true)
	if err != nil {
		t.Fatal(err)
	}
	info := res.Cert
	cert, _ := docsign.ParseCertPEM(info.CertPEM)
	ca, _ := docsign.ParseCertPEM(res.CAPEM)
	out, err := docsign.SignPDF(docsign.Request{PDF: docsigntest.PDF(1), Cert: cert, CA: ca, Name: id.DisplayName, Time: time.Now(),
		Signer: &docsign.RemoteSigner{Ctx: context.Background(), Pub: cert.PublicKey, Fn: func(_ context.Context, d []byte) ([]byte, error) {
			if len(d) != sha256.Size {
				t.Fatal("not a digest")
			}
			return a.SignDigest(id.UserID, info.Serial, d)
		}}})
	if err != nil {
		t.Fatal(err)
	}
	return out
}
