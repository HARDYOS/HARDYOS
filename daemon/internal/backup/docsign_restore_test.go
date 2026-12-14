package backup

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/docsign"
	"github.com/hardyos/hardyos/daemon/internal/docsign/docsigntest"
)

// The document signing CA goes into backups with keys, so after a restore
// on a reinstalled server its old signatures are this server's again
// (decision 599). People's keys aren't kept: their next signing gets a new
// certificate from the same CA.
func TestDocSignCARestored(t *testing.T) {
	r, _, root := newRoot(t)
	ctx := context.Background()
	auth := &docsign.Authority{Dir: filepath.Join(root, "var/lib/hardyos/keys/docsign"), KeyBits: 2048}
	id := docsign.Identity{UserID: 3, Username: "cade", DisplayName: "Cade", Server: "nas"}
	signed := signFor(t, auth, id)

	files, err := r.Collect(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range files {
		got[f.Path] = true
		if filepath.Dir(f.Path) == "var/lib/hardyos/keys/docsign" && !f.Secret {
			t.Errorf("%s isn't marked secret", f.Path)
		}
		if filepath.Base(f.Path) != "ca.key" && filepath.Ext(f.Path) == ".pem" {
			t.Errorf("a person's signing key %s went into the backup", f.Path)
		}
	}
	for _, p := range []string{DocSignCAKey, DocSignCACert, DocSignState} {
		if !got[p] {
			t.Fatalf("%s isn't in the backup", p)
		}
	}
	if nokeys, _ := r.Collect(ctx, false); len(nokeys) > 0 {
		for _, f := range nokeys {
			if f.Path == DocSignCAKey {
				t.Fatal("the CA key is in a backup without keys")
			}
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
	if res := r2.ApplyPending(ctx); res == nil || !res.OK {
		t.Fatalf("restore = %+v", res)
	}
	dir2 := filepath.Join(root2, "var/lib/hardyos/keys/docsign")
	if fi, err := os.Stat(dir2); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("restored folder: %v %v", fi, err)
	}
	auth2 := &docsign.Authority{Dir: dir2, KeyBits: 2048}
	st, err := auth2.List()
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := docsign.ParseCertPEM(st.CAPEM)
	v, err := docsign.Verify(signed, ca, nil)
	if err != nil || !v.Unchanged || v.Signatures[0].Trust != docsign.TrustThisServer {
		t.Fatalf("after restore = %+v %v", v, err)
	}
	// Signing goes on with a new certificate from the restored CA.
	again := signFor(t, auth2, id)
	if v, _ := docsign.Verify(again, ca, nil); v.Signatures[0].Trust != docsign.TrustThisServer {
		t.Fatalf("new signature = %+v", v.Signatures[0])
	}
}

func signFor(t *testing.T, a *docsign.Authority, id docsign.Identity) []byte {
	t.Helper()
	info, caPEM, _, err := a.Cert(id, true)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := docsign.ParseCertPEM(info.CertPEM)
	ca, _ := docsign.ParseCertPEM(caPEM)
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
