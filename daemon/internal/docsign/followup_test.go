package docsign

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/docsign/docsigntest"
)

// A restore with many refused CA certificates (some twice) leaves at most
// MaxPendingCAs, each once, and they can all be acknowledged in chunks of
// MaxAck; an Ack with more, or with something that isn't a fingerprint, is
// refused.
func TestPendingCAsDedupedCappedAndAcked(t *testing.T) {
	a := testAuthority(t)
	if _, err := a.Cert(cade, true); err != nil {
		t.Fatal(err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	var bundle bytes.Buffer
	for i := range MaxPendingCAs + 30 {
		c := &x509.Certificate{SerialNumber: big.NewInt(int64(100 + i)), Subject: pkix.Name{CommonName: "Other CA " + strconv.Itoa(i)},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
		if err != nil {
			t.Fatal(err)
		}
		bundle.WriteString(certPEM(der))
		if i < 5 {
			bundle.WriteString(certPEM(der)) // twice
		}
	}
	rdir := filepath.Join(a.Dir, RestoredDir)
	_ = os.MkdirAll(rdir, 0o700)
	_ = os.WriteFile(filepath.Join(rdir, previousCAsFile), bundle.Bytes(), 0o600)
	st, err := a.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.RejectedCAs) != MaxPendingCAs {
		t.Fatalf("%d refused CAs pending, want %d", len(st.RejectedCAs), MaxPendingCAs)
	}
	fps := map[string]bool{}
	for _, e := range st.RejectedCAs {
		f := PendingFingerprint(e)
		if !IsFingerprint(f) || fps[f] {
			t.Fatalf("pending entry %q (seen %t)", e, fps[f])
		}
		fps[f] = true
	}
	// The same restore again adds nothing twice.
	_ = os.MkdirAll(rdir, 0o700)
	_ = os.WriteFile(filepath.Join(rdir, previousCAsFile), bundle.Bytes(), 0o600)
	if again, _ := a.List(); len(again.RejectedCAs) != MaxPendingCAs {
		t.Fatalf("after a second restore: %d pending", len(again.RejectedCAs))
	}

	all := make([]string, 0, len(fps))
	for f := range fps {
		all = append(all, f)
	}
	all = append(all, strings.Repeat("a", 64)) // unknown: fine
	if err := a.Ack(all); !errors.Is(err, ErrBadArgs) {
		t.Fatalf("ack of %d = %v", len(all), err)
	}
	for _, bad := range []string{st.RejectedCAs[0], strings.Repeat("A", 64), "abc", ""} {
		if err := a.Ack([]string{bad}); !errors.Is(err, ErrBadArgs) {
			t.Fatalf("ack of %q = %v", bad, err)
		}
	}
	for len(all) > 0 {
		n := min(len(all), MaxAck)
		if err := a.Ack(all[:n]); err != nil {
			t.Fatal(err)
		}
		all = all[n:]
	}
	if again, _ := a.List(); len(again.RejectedCAs) != 0 {
		t.Fatalf("%d still pending after acking all", len(again.RejectedCAs))
	}
}

// With a cutoff (an account deleted or handed on) superseded certificates
// are revoked too; by account without one they're left alone.
func TestRevokeIssuedBeforeIncludesSuperseded(t *testing.T) {
	a := testAuthority(t)
	first, err := a.Cert(cade, true)
	if err != nil {
		t.Fatal(err)
	}
	renamed := cade
	renamed.DisplayName = "Cade H."
	second, err := a.Cert(renamed, true)
	if err != nil || second.Cert.Serial == first.Cert.Serial {
		t.Fatalf("renamed = %+v %v", second, err)
	}
	out, err := a.RevokeIssuedBefore(cade.UserID, "gone", time.Now().Add(time.Minute))
	if err != nil || len(out) != 2 {
		t.Fatalf("revoked %+v %v", out, err)
	}
	st, _ := a.List()
	for _, c := range st.Certs {
		if c.RevokedAt == nil {
			t.Errorf("%s (superseded %t) not revoked", c.Serial, c.Superseded)
		}
	}

	b := testAuthority(t)
	_, _ = b.Cert(cade, true)
	_, _ = b.Cert(renamed, true)
	out, err = b.Revoke(cade.UserID, "", "admin")
	if err != nil || len(out) != 1 {
		t.Fatalf("revoke by account = %+v %v", out, err)
	}
}

// The parent's own check of what a worker signed refuses anything but one
// appended signature over the whole file by the expected certificate.
func TestCheckSignedUpdateRefuses(t *testing.T) {
	a := testAuthority(t)
	pdf := docsigntest.PDF(1)
	out, info := signWith(t, a, cade, pdf, true)
	cert, _ := ParseCertPEM(info.CertPEM)
	orig := len(pdf)
	if err := checkSignedUpdate(out, orig, cert); err != nil {
		t.Fatalf("good signature: %v", err)
	}
	m := byteRangeRE.FindSubmatch(out[orig:])
	gapStart, _ := strconv.Atoi(string(m[2]))
	if orig+5 >= gapStart {
		t.Fatal("no room before the signature")
	}
	flip := func(i int) []byte {
		b := bytes.Clone(out)
		b[i] ^= 0x01
		return b
	}
	other, _ := a.Cert(Identity{UserID: 8, Username: "bob", DisplayName: "Bob", Server: "nas.example"}, true)
	otherCert, _ := ParseCertPEM(other.Cert.CertPEM)
	for _, c := range []struct {
		name string
		out  []byte
		cert *x509.Certificate
		want string
	}{
		{"a byte in the appended part", flip(orig + 5), cert, ""},
		{"a byte in the original", flip(15), cert, ""},
		{"a byte after the signature", flip(len(out) - 3), cert, ""},
		{"trailing data", append(bytes.Clone(out), "%more\n1 0 obj\n<<>>\nendobj\n"...), cert, "doesn't cover"},
		{"a second /ByteRange", append(bytes.Clone(out), "\n/ByteRange [0 10 20 30]\n"...), cert, "not exactly one"},
		{"the wrong certificate", out, otherCert, "another certificate"},
	} {
		err := checkSignedUpdate(c.out, orig, c.cert)
		if err == nil || (c.want != "" && !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
