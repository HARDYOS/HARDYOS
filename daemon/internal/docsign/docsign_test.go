package docsign

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/docsign/docsigntest"
)

func testAuthority(t *testing.T) *Authority {
	t.Helper()
	return &Authority{Dir: filepath.Join(t.TempDir(), "docsign"), KeyBits: 2048, Server: func() string { return "nas.example" }}
}

func signaturePNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, 200, 60))
	for x := 10; x < 190; x++ {
		img.Set(x, 30+(x%20)-10, color.NRGBA{0, 0, 80, 255})
	}
	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return buf.Bytes()
}

var cade = Identity{UserID: 7, Username: "cade", DisplayName: "Cade Hardy", Server: "nas.example"}

// signWith signs pdf as id through the authority (the same path the API
// takes, minus the socket).
func signWith(t *testing.T, a *Authority, id Identity, pdf []byte, visible bool) ([]byte, CertInfo) {
	t.Helper()
	info, caPEM, _, err := a.Cert(id, true)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := ParseCertPEM(info.CertPEM)
	ca, _ := ParseCertPEM(caPEM)
	req := Request{PDF: pdf, Cert: cert, CA: ca, Name: id.DisplayName, Reason: "Approved", Time: time.Now(),
		Signer: &RemoteSigner{Ctx: context.Background(), Pub: cert.PublicKey, Fn: func(_ context.Context, d []byte) ([]byte, error) {
			return a.SignDigest(id.UserID, info.Serial, d)
		}}}
	if visible {
		clean, err := CleanSignatureImage(signaturePNG(t))
		if err != nil {
			t.Fatal(err)
		}
		st, err := Stamp{Image: clean, Name: id.DisplayName, User: id.Username, Server: id.Server, Time: time.Now(), Aspect: 2.5}.PNG()
		if err != nil {
			t.Fatal(err)
		}
		req.Placement = &Placement{Page: 1, X: 350, Y: 60, Width: 200, Height: 80}
		req.StampPNG = st
	}
	out, err := SignPDF(req)
	if err != nil {
		t.Fatal(err)
	}
	return out, info
}

func caOf(t *testing.T, a *Authority) (*x509.Certificate, map[string]time.Time) {
	st, err := a.List()
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ParseCertPEM(st.CAPEM)
	if err != nil {
		t.Fatal(err)
	}
	rev := map[string]time.Time{}
	for _, c := range st.Certs {
		if c.RevokedAt != nil {
			rev[c.Serial] = *c.RevokedAt
		}
	}
	return ca, rev
}

func TestSignAndVerify(t *testing.T) {
	a := testAuthority(t)
	in := docsigntest.PDF(3)
	out, info := signWith(t, a, cade, in, true)
	if !bytes.HasPrefix(out, in) {
		t.Fatal("signing must be an incremental update that keeps the original bytes")
	}
	ca, rev := caOf(t, a)
	v, err := Verify(out, ca, rev)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Signed || !v.Unchanged || len(v.Signatures) != 1 {
		t.Fatalf("verification = %+v", v)
	}
	s := v.Signatures[0]
	if !s.Intact || !s.WholeFile || s.Trust != TrustThisServer || s.Name != "Cade Hardy" || s.Username != "cade" || s.Server != "nas.example" || s.Serial != info.Serial || s.SignedAt == nil {
		t.Fatalf("signature = %+v", s)
	}
	if n, err := PageCount(out); err != nil || n != 3 {
		t.Fatalf("pages = %d %v", n, err)
	}

	// The same file checked against another server's CA: signed, but not by this server.
	other := testAuthority(t)
	oca, _ := caOf(t, other)
	v, _ = Verify(out, oca, nil)
	if v.Signatures[0].Trust != TrustOther || !v.Signatures[0].Intact || !v.Unchanged {
		t.Fatalf("other server = %+v", v.Signatures[0])
	}

	// An unsigned PDF.
	v, err = Verify(in, ca, rev)
	if err != nil || v.Signed || v.Unchanged {
		t.Fatalf("unsigned = %+v %v", v, err)
	}
}

func TestTamperDetected(t *testing.T) {
	a := testAuthority(t)
	out, _ := signWith(t, a, cade, docsigntest.PDF(1), false)
	ca, rev := caOf(t, a)
	// Change one byte of the page text ("Page 1" -> "Page 9").
	i := bytes.Index(out, []byte("Page 1 of"))
	if i < 0 {
		t.Fatal("text not found")
	}
	bad := bytes.Clone(out)
	bad[i+5] = '9'
	v, err := Verify(bad, ca, rev)
	if err != nil {
		t.Fatal(err)
	}
	if v.Unchanged || v.Signatures[0].Intact || v.Signatures[0].Trust != TrustInvalid {
		t.Fatalf("a changed byte wasn't noticed: %+v", v.Signatures[0])
	}
	// Bytes appended after signing: the signature is intact but no longer
	// covers the whole file.
	more := append(bytes.Clone(out), []byte("1 0 obj\n<< /Type /Catalog >>\nendobj\n")...)
	v, _ = Verify(more, ca, rev)
	if v.Unchanged || !v.Signatures[0].Intact || v.Signatures[0].WholeFile {
		t.Fatalf("an addition wasn't noticed: %+v", v.Signatures[0])
	}
}

func TestCertIssueRevokeReissue(t *testing.T) {
	a := testAuthority(t)
	if _, _, _, err := a.Cert(cade, false); !errors.Is(err, ErrNoCert) {
		t.Fatalf("without issue = %v", err)
	}
	first, _, issued, err := a.Cert(cade, true)
	if err != nil || !issued {
		t.Fatal(err)
	}
	again, _, issued, _ := a.Cert(cade, true)
	if issued || again.Serial != first.Serial {
		t.Fatal("a second call issued another certificate")
	}
	cert, _ := ParseCertPEM(first.CertPEM)
	if cert.Subject.CommonName != "Cade Hardy" || cert.IsCA || cert.NotAfter.Sub(cert.NotBefore) < 700*24*time.Hour ||
		cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		t.Fatalf("certificate = %+v", cert.Subject)
	}
	// A signed file before revocation stays valid afterwards; signing stops.
	signed, _ := signWith(t, a, cade, docsigntest.PDF(1), false)
	time.Sleep(10 * time.Millisecond)
	revoked, err := a.Revoke(cade.UserID, "admin")
	if err != nil || len(revoked) != 1 || revoked[0].Serial != first.Serial {
		t.Fatalf("revoke = %+v %v", revoked, err)
	}
	d := sha256.Sum256([]byte("x"))
	if _, err := a.SignDigest(cade.UserID, first.Serial, d[:]); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked key signed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(a.Dir, keyFile(first.Serial))); !os.IsNotExist(err) {
		t.Fatal("the revoked key is still on disk")
	}
	ca, rev := caOf(t, a)
	v, _ := Verify(signed, ca, rev)
	if v.Signatures[0].Trust != TrustThisServer || v.Signatures[0].RevokedAt == nil {
		t.Fatalf("signed before revocation = %+v", v.Signatures[0])
	}
	// Reissue: the next call makes a new one.
	next, _, issued, err := a.Cert(cade, true)
	if err != nil || !issued || next.Serial == first.Serial {
		t.Fatal("no new certificate after revocation")
	}
	// A changed display name supersedes the old certificate.
	renamed := cade
	renamed.DisplayName = "Cade H."
	third, _, issued, _ := a.Cert(renamed, true)
	if !issued || third.Serial == next.Serial {
		t.Fatal("a new name didn't get a new certificate")
	}
	if _, err := a.SignDigest(cade.UserID, next.Serial, d[:]); !errors.Is(err, ErrMismatch) {
		t.Fatalf("superseded key signed: %v", err)
	}
	// Someone else's serial never signs for this person.
	bob := Identity{UserID: 8, Username: "bob", Server: "nas.example"}
	bobs, _, _, _ := a.Cert(bob, true)
	if _, err := a.SignDigest(cade.UserID, bobs.Serial, d[:]); !errors.Is(err, ErrMismatch) {
		t.Fatalf("signed with another person's key: %v", err)
	}
	if _, err := a.SignDigest(bob.UserID, bobs.Serial, d[:5]); !errors.Is(err, ErrBadArgs) {
		t.Fatalf("short digest: %v", err)
	}
	// The CA key file and every key are private to root.
	for _, name := range []string{caKeyFile, keyFile(bobs.Serial)} {
		fi, err := os.Stat(filepath.Join(a.Dir, name))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", name, fi, err)
		}
	}
	for _, bad := range []Identity{{}, {UserID: 1, Username: "../x", Server: "s"}, {UserID: 1, Username: "a", Server: "s", DisplayName: "a\nb"}} {
		if _, _, _, err := a.Cert(bad, true); !errors.Is(err, ErrBadArgs) {
			t.Errorf("%+v accepted", bad)
		}
	}
}

func TestBadInput(t *testing.T) {
	if _, err := SignPDF(Request{PDF: []byte("not a pdf")}); !errors.Is(err, ErrNotPDF) {
		t.Fatalf("junk = %v", err)
	}
	if _, err := Verify([]byte("%PDF-1.4\ngarbage"), nil, nil); !errors.Is(err, ErrNotPDF) {
		t.Fatalf("junk verify = %v", err)
	}
	if _, err := CleanSignatureImage([]byte("GIF89a")); !errors.Is(err, ErrBadImage) {
		t.Fatal("non-PNG accepted")
	}
	big := image.NewNRGBA(image.Rect(0, 0, 2100, 10))
	var buf bytes.Buffer
	_ = png.Encode(&buf, big)
	if _, err := CleanSignatureImage(buf.Bytes()); !errors.Is(err, ErrBadImage) {
		t.Fatal("oversized PNG accepted")
	}
	a := testAuthority(t)
	_, caPEM, _, _ := a.Cert(cade, true)
	ca, _ := ParseCertPEM(caPEM)
	info, _, _, _ := a.Cert(cade, false)
	cert, _ := ParseCertPEM(info.CertPEM)
	_, err := SignPDF(Request{PDF: docsigntest.PDF(1), Cert: cert, CA: ca, Signer: &RemoteSigner{Pub: cert.PublicKey},
		Placement: &Placement{Page: 4, Width: 100, Height: 40}, StampPNG: []byte{1}})
	if !errors.Is(err, ErrBadArgs) {
		t.Fatalf("page out of range = %v", err)
	}
}

// TestExternalTools checks a signed PDF with tools that share no code
// with ours: poppler's pdfsig, qpdf --check, and OpenSSL on the embedded
// CMS. CI's Go job installs them and sets HARDYOS_PDF_TOOLS=1 so a
// missing tool fails instead of skipping.
func TestExternalTools(t *testing.T) {
	need := os.Getenv("HARDYOS_PDF_TOOLS") == "1"
	for _, tool := range []string{"pdfsig", "qpdf", "openssl"} {
		if _, err := exec.LookPath(tool); err != nil {
			if need {
				t.Fatalf("%s is missing", tool)
			}
			t.Skipf("%s isn't installed", tool)
		}
	}
	a := testAuthority(t)
	out, _ := signWith(t, a, cade, docsigntest.PDF(2), true)
	dir := t.TempDir()
	f := filepath.Join(dir, "signed.pdf")
	if err := os.WriteFile(f, out, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := exec.Command("pdfsig", f).CombinedOutput()
	t.Logf("pdfsig:\n%s", res)
	if err != nil && !bytes.Contains(res, []byte("Signature is Valid")) {
		t.Fatalf("pdfsig: %v", err)
	}
	if !bytes.Contains(res, []byte("Signature is Valid")) || !bytes.Contains(res, []byte("Total document signed")) || !bytes.Contains(res, []byte("Cade Hardy")) {
		t.Fatal("pdfsig doesn't report a valid signature over the whole document")
	}
	if res, err := exec.Command("qpdf", "--check", f).CombinedOutput(); err != nil {
		t.Fatalf("qpdf --check: %v\n%s", err, res)
	}

	// OpenSSL: take the CMS out of /Contents and verify it, detached,
	// over the ByteRange, with this server's CA as the only trust anchor.
	ca, rev := caOf(t, a)
	v, _ := Verify(out, ca, rev)
	if !v.Unchanged {
		t.Fatal("our own check fails")
	}
	i := bytes.LastIndex(out, []byte("/ByteRange"))
	var r [4]int64
	if _, err := fmt.Sscanf(strings.TrimLeft(string(out[i+len("/ByteRange"):]), " ["), "%d %d %d %d", &r[0], &r[1], &r[2], &r[3]); err != nil {
		t.Fatal(err)
	}
	hexDER := strings.TrimRight(string(out[r[1]+1:r[2]-1]), "0")
	if len(hexDER)%2 == 1 {
		hexDER += "0"
	}
	der, err := hex.DecodeString(hexDER)
	if err != nil {
		t.Fatal(err)
	}
	content := append(bytes.Clone(out[:r[1]]), out[r[2]:r[2]+r[3]]...)
	st, _ := a.List()
	files := map[string][]byte{"sig.der": der, "content.bin": content, "ca.pem": []byte(st.CAPEM)}
	for n, b := range files {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", "sig.der", "-content", "content.bin",
		"-CAfile", "ca.pem", "-purpose", "any", "-out", os.DevNull)
	cmd.Dir = dir
	if res, err := cmd.CombinedOutput(); err != nil || !bytes.Contains(res, []byte("Verification successful")) {
		t.Fatalf("openssl cms -verify: %v\n%s", err, res)
	}
	// And the same with one byte of the content changed fails.
	content[100] ^= 1
	_ = os.WriteFile(filepath.Join(dir, "content.bin"), content, 0o600)
	cmd = exec.Command("openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", "sig.der", "-content", "content.bin",
		"-CAfile", "ca.pem", "-purpose", "any", "-out", os.DevNull)
	cmd.Dir = dir
	if res, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("openssl accepted changed content:\n%s", res)
	}
}

func TestPDFSafeStrings(t *testing.T) {
	if got := PDFSafe("Plain (ASCII) \\ text\n"); got != "Plain (ASCII) \\ text" {
		t.Fatalf("ascii = %q", got)
	}
	// In UTF-16 these would put a ')' or '(' byte into the PDF string.
	if got := PDFSafe("Zoë) /ByteRange [0 0 0 0] ("); strings.ContainsAny(got, "()") {
		t.Fatalf("non-ascii = %q", got)
	}
	if got := PDFSafe("Zoë"); got != "Zoë" {
		t.Fatalf("accents lost: %q", got)
	}
	// A reason that tries to write into the signature dictionary leaves a
	// signature that still verifies.
	a := testAuthority(t)
	info, caPEM, _, _ := a.Cert(cade, true)
	cert, _ := ParseCertPEM(info.CertPEM)
	ca, _ := ParseCertPEM(caPEM)
	out, err := SignPDF(Request{PDF: docsigntest.PDF(1), Cert: cert, CA: ca, Name: "Zoë", Reason: "ok é) /Contents <00> /X (", Time: time.Now(),
		Signer: &RemoteSigner{Ctx: context.Background(), Pub: cert.PublicKey, Fn: func(_ context.Context, d []byte) ([]byte, error) { return a.SignDigest(cade.UserID, info.Serial, d) }}})
	if err != nil {
		t.Fatal(err)
	}
	v, err := Verify(out, ca, nil)
	if err != nil || !v.Unchanged || len(v.Signatures) != 1 || v.Signatures[0].Trust != TrustThisServer {
		t.Fatalf("verify = %+v %v", v, err)
	}
}
