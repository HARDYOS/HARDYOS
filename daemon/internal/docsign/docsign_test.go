package docsign

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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
	res, err := a.Cert(id, true)
	if err != nil {
		t.Fatal(err)
	}
	info := res.Cert
	cert, _ := ParseCertPEM(info.CertPEM)
	ca, _ := ParseCertPEM(res.CAPEM)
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

func caOf(t *testing.T, a *Authority) ([]*x509.Certificate, map[string]time.Time) {
	st, err := a.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Roots()) == 0 {
		t.Fatal("no CA")
	}
	return st.Roots(), st.Revoked()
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

	// The same file checked against another server's CA: signed, but not by this server.
	other := testAuthority(t)
	_, _ = other.Cert(cade, true)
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
	if _, err := a.Cert(cade, false); !errors.Is(err, ErrNoCert) {
		t.Fatalf("without issue = %v", err)
	}
	// Reading never makes the CA.
	if st, err := a.List(); err != nil || st.CAPEM != "" {
		t.Fatalf("list made a CA: %v", err)
	}
	r, err := a.Cert(cade, true)
	if err != nil || !r.Issued || !r.CACreated {
		t.Fatal(err)
	}
	first := r.Cert
	r, _ = a.Cert(cade, true)
	if r.Issued || r.CACreated || r.Cert.Serial != first.Serial {
		t.Fatal("a second call issued another certificate")
	}
	cert, _ := ParseCertPEM(first.CertPEM)
	if cert.Subject.CommonName != "Cade Hardy" || cert.IsCA || cert.NotAfter.Sub(cert.NotBefore) < 700*24*time.Hour ||
		cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 || len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageEmailProtection || len(cert.UnknownExtKeyUsage) != 2 {
		t.Fatalf("certificate = %+v %v %v", cert.Subject, cert.ExtKeyUsage, cert.UnknownExtKeyUsage)
	}
	ca, _ := ParseCertPEM(r.CAPEM)
	if !ca.PermittedDNSDomainsCritical || len(ca.ExcludedDNSDomains) != 1 || len(ca.ExcludedIPRanges) != 2 || len(ca.UnknownExtKeyUsage) != 2 || len(ca.ExtKeyUsage) != 1 || IsSigningCAProfile(ca) != nil {
		t.Fatalf("CA constraints = %v %v %v", ca.ExcludedDNSDomains, ca.ExcludedIPRanges, ca.UnknownExtKeyUsage)
	}
	// The CA can't vouch for a web server.
	k, _ := rsa.GenerateKey(rand.Reader, 1024)
	tls := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "www.example.com"}, DNSNames: []string{"www.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	caKeyPEM, _ := os.ReadFile(filepath.Join(a.Dir, caKeyFile))
	caKey, _ := decodeKey(caKeyPEM)
	der, err := x509.CreateCertificate(rand.Reader, tls, ca, &k.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "www.example.com"}); err == nil {
		t.Fatal("a TLS certificate from the signing CA verified")
	}

	// A file signed before revocation shows the revocation; signing stops.
	signed, _ := signWith(t, a, cade, docsigntest.PDF(1), false)
	revoked, err := a.Revoke(cade.UserID, "", "admin")
	if err != nil || len(revoked) != 1 || revoked[0].Serial != first.Serial {
		t.Fatalf("revoke = %+v %v", revoked, err)
	}
	if _, err := a.Revoke(cade.UserID, "", "admin"); !errors.Is(err, ErrNoCert) {
		t.Fatalf("second revoke = %v", err)
	}
	d := sha256.Sum256([]byte("x"))
	if _, err := a.SignDigest(cade.UserID, first.Serial, d[:]); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked key signed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(a.Dir, keyFile(first.Serial))); !os.IsNotExist(err) {
		t.Fatal("the revoked key is still on disk")
	}
	roots2, rev := caOf(t, a)
	v, _ := Verify(signed, roots2, rev)
	if v.Signatures[0].Trust != TrustRevoked || v.Signatures[0].RevokedAt == nil || v.Trusted {
		t.Fatalf("signed before revocation = %+v", v.Signatures[0])
	}
	// Reissue: the next call makes a new one.
	r, err = a.Cert(cade, true)
	if err != nil || !r.Issued || r.CACreated || r.Cert.Serial == first.Serial {
		t.Fatal("no new certificate after revocation")
	}
	next := r.Cert
	// A changed display name supersedes the old certificate.
	renamed := cade
	renamed.DisplayName = "Cade H."
	if r, _ = a.Cert(renamed, true); !r.Issued || r.Cert.Serial == next.Serial {
		t.Fatal("a new name didn't get a new certificate")
	}
	if _, err := a.SignDigest(cade.UserID, next.Serial, d[:]); !errors.Is(err, ErrMismatch) {
		t.Fatalf("superseded key signed: %v", err)
	}
	// Someone else's serial never signs for this person; revoking by serial works.
	bob := Identity{UserID: 8, Username: "bob", Server: "nas.example"}
	br, _ := a.Cert(bob, true)
	if _, err := a.SignDigest(cade.UserID, br.Cert.Serial, d[:]); !errors.Is(err, ErrMismatch) {
		t.Fatalf("signed with another person's key: %v", err)
	}
	if _, err := a.SignDigest(bob.UserID, br.Cert.Serial, d[:5]); !errors.Is(err, ErrBadArgs) {
		t.Fatalf("short digest: %v", err)
	}
	for _, name := range []string{caKeyFile, keyFile(br.Cert.Serial)} {
		fi, err := os.Stat(filepath.Join(a.Dir, name))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", name, fi, err)
		}
	}
	if out, err := a.Revoke(0, br.Cert.Serial, "admin"); err != nil || len(out) != 1 || out[0].Username != "bob" {
		t.Fatalf("revoke by serial = %+v %v", out, err)
	}
	for _, bad := range []Identity{{}, {UserID: 1, Username: "../x", Server: "s"}, {UserID: 1, Username: "a", Server: "s", DisplayName: "a\nb"}} {
		if _, err := a.Cert(bad, true); !errors.Is(err, ErrBadArgs) {
			t.Errorf("%+v accepted", bad)
		}
	}
}

// A restore brings back the CA certificates and the certificate list,
// never a key: the restored CA joins the previous CAs, a fresh CA signs
// from then on, and revocations made after the backup survive it.
func TestRestoredFilesMerge(t *testing.T) {
	old := testAuthority(t)
	r, _ := old.Cert(cade, true)
	signed, _ := signWith(t, old, cade, docsigntest.PDF(1), false)
	backup := map[string][]byte{}
	for _, n := range BackupFiles {
		if b, err := os.ReadFile(filepath.Join(old.Dir, n)); err == nil {
			backup[n] = b
		}
	}
	if _, ok := backup[caKeyFile]; ok || backup[caCertFile] == nil || backup[stateFile] == nil {
		t.Fatalf("backup files = %v", BackupFiles)
	}

	// A new server that has its own CA and a revocation the backup doesn't know.
	a := testAuthority(t)
	_, _ = a.Cert(Identity{UserID: 8, Username: "bob", Server: "nas.example"}, true)
	_ = os.MkdirAll(filepath.Join(a.Dir, RestoredDir), 0o700)
	for n, b := range backup {
		_ = os.WriteFile(filepath.Join(a.Dir, RestoredDir, n), b, 0o600)
	}
	// A crafted CA in the backup (no document signing profile) is refused.
	k, _ := rsa.GenerateKey(rand.Reader, 1024)
	evil := &x509.Certificate{SerialNumber: big.NewInt(5), Subject: pkix.Name{CommonName: "Evil CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	evilDER, _ := x509.CreateCertificate(rand.Reader, evil, evil, &k.PublicKey, k)
	_ = os.WriteFile(filepath.Join(a.Dir, RestoredDir, previousCAsFile), []byte(certPEM(evilDER)), 0o600)
	st, err := a.List()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(a.Dir, RestoredDir)); !os.IsNotExist(err) {
		t.Fatal("the restored files are still there")
	}
	if len(st.Roots()) != 2 {
		t.Fatalf("roots = %d", len(st.Roots()))
	}
	oldCA, _ := ParseCertPEM(string(backup[caCertFile]))
	if len(st.RestoredCAs) != 1 || st.RestoredCAs[0] != Fingerprint(oldCA) || len(st.RejectedCAs) != 1 {
		t.Fatalf("restored %v, rejected %v", st.RestoredCAs, st.RejectedCAs)
	}
	// Kept until hardyd has audited them.
	if again, _ := a.List(); len(again.RestoredCAs) != 1 || len(again.RejectedCAs) != 1 {
		t.Fatal("restored CAs lost before they were acknowledged")
	}
	if err := a.Ack([]string{PendingFingerprint(st.RestoredCAs[0]), PendingFingerprint(st.RejectedCAs[0])}); err != nil {
		t.Fatal(err)
	}
	if again, _ := a.List(); len(again.RestoredCAs) != 0 || len(again.RejectedCAs) != 0 || len(again.Roots()) != 2 {
		t.Fatalf("after ack = %v %v", again.RestoredCAs, again.RejectedCAs)
	}
	// An earlier CA that isn't of the profile (merged before the check
	// existed) is ignored when read.
	prev, _ := os.ReadFile(filepath.Join(a.Dir, previousCAsFile))
	_ = os.WriteFile(filepath.Join(a.Dir, previousCAsFile), append(prev, []byte(certPEM(evilDER))...), 0o600)
	if again, _ := a.List(); len(again.Roots()) != 2 {
		t.Fatalf("roots with an old unchecked CA = %d", len(again.Roots()))
	}
	v, _ := Verify(signed, st.Roots(), st.Revoked())
	if !v.Trusted || v.Signatures[0].Trust != TrustThisServer {
		t.Fatalf("old signature after restore = %+v", v.Signatures[0])
	}
	// cade's old certificate has no key here: it can't sign, a new one is issued.
	var got *CertInfo
	for i := range st.Certs {
		if st.Certs[i].Serial == r.Cert.Serial {
			got = &st.Certs[i]
		}
	}
	if got == nil || !got.Superseded {
		t.Fatalf("restored certificate = %+v", got)
	}
	nr, err := a.Cert(cade, true)
	if err != nil || !nr.Issued || nr.CACreated {
		t.Fatalf("after restore = %+v %v", nr, err)
	}
	// Revoke on this server, then restore the same (older) backup again:
	// the revocation stays.
	if _, err := a.Revoke(cade.UserID, "", "admin"); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Join(a.Dir, RestoredDir), 0o700)
	for n, b := range backup {
		_ = os.WriteFile(filepath.Join(a.Dir, RestoredDir, n), b, 0o600)
	}
	st, _ = a.List()
	for _, c := range st.Certs {
		if c.Serial == nr.Cert.Serial && c.RevokedAt == nil {
			t.Fatal("a restore undid a revocation")
		}
	}
	// An old backup's revocation also comes in.
	oldRev, _ := old.Revoke(cade.UserID, "", "old-admin")
	b, _ := os.ReadFile(filepath.Join(old.Dir, stateFile))
	_ = os.MkdirAll(filepath.Join(a.Dir, RestoredDir), 0o700)
	_ = os.WriteFile(filepath.Join(a.Dir, RestoredDir, stateFile), b, 0o600)
	st, _ = a.List()
	if _, ok := st.Revoked()[oldRev[0].Serial]; !ok {
		t.Fatal("the restored revocation was lost")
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
	r, _ := a.Cert(cade, true)
	ca, _ := ParseCertPEM(r.CAPEM)
	cert, _ := ParseCertPEM(r.Cert.CertPEM)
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
	for _, tool := range []string{"pdfsig", "qpdf", "openssl", "certutil"} {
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
	// An NSS database that trusts this server's CA, as a reader would
	// after adding it: pdfsig must then call the certificate trusted.
	st, _ := a.List()
	nss := filepath.Join(dir, "nss")
	_ = os.MkdirAll(nss, 0o700)
	_ = os.WriteFile(filepath.Join(dir, "ca-trust.pem"), []byte(st.CAPEM), 0o600)
	for _, args := range [][]string{
		{"-N", "-d", "sql:" + nss, "--empty-password"},
		{"-A", "-d", "sql:" + nss, "-n", "hardlineos-docsign", "-t", "CT,C,C", "-i", filepath.Join(dir, "ca-trust.pem")},
	} {
		if out, err := exec.Command("certutil", args...).CombinedOutput(); err != nil {
			t.Fatalf("certutil %v: %v\n%s", args, err, out)
		}
	}
	res, err := exec.Command("pdfsig", "-nssdir", "sql:"+nss, f).CombinedOutput()
	t.Logf("pdfsig:\n%s", res)
	if err != nil && !bytes.Contains(res, []byte("Signature is Valid")) {
		t.Fatalf("pdfsig: %v", err)
	}
	for _, want := range []string{"Signature is Valid", "Total document signed", "Cade Hardy", "Certificate is Trusted"} {
		if !bytes.Contains(res, []byte(want)) {
			t.Fatalf("pdfsig doesn't say %q", want)
		}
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
	r, _ := a.Cert(cade, true)
	info := r.Cert
	cert, _ := ParseCertPEM(info.CertPEM)
	ca, _ := ParseCertPEM(r.CAPEM)
	out, err := SignPDF(Request{PDF: docsigntest.PDF(1), Cert: cert, CA: ca, Name: "Zoë", Reason: "ok é) /Contents <00> /X (", Time: time.Now(),
		Signer: &RemoteSigner{Ctx: context.Background(), Pub: cert.PublicKey, Fn: func(_ context.Context, d []byte) ([]byte, error) { return a.SignDigest(cade.UserID, info.Serial, d) }}})
	if err != nil {
		t.Fatal(err)
	}
	v, err := Verify(out, []*x509.Certificate{ca}, nil)
	if err != nil || !v.Unchanged || len(v.Signatures) != 1 || v.Signatures[0].Trust != TrustThisServer {
		t.Fatalf("verify = %+v %v", v, err)
	}
}

// appendUpdate adds an incremental update that replaces object num.
func appendUpdate(t *testing.T, pdf []byte, num int, body string) []byte {
	t.Helper()
	sx := regexp.MustCompile(`startxref\s+(\d+)\s+%%EOF\s*$`).FindSubmatch(pdf)
	sz := regexp.MustCompile(`/Size (\d+)`).FindAllSubmatch(pdf, -1)
	if sx == nil || len(sz) == 0 {
		t.Fatal("no startxref or /Size")
	}
	out := bytes.Clone(pdf)
	off := len(out)
	out = append(out, fmt.Sprintf("%d 0 obj\n%s\nendobj\n", num, body)...)
	x := len(out)
	out = append(out, fmt.Sprintf("xref\n%d 1\n%010d 00000 n \ntrailer\n<< /Size %s /Root 1 0 R /Prev %s >>\nstartxref\n%d\n%%%%EOF\n", num, off, sz[len(sz)-1][1], sx[1], x)...)
	return out
}

// A signs; someone rewrites page 1 in an update and B signs that: every
// signature is listed, A's covers only the earlier version.
func TestEarlierSignatureCoversEarlierVersion(t *testing.T) {
	a := testAuthority(t)
	first, _ := signWith(t, a, cade, docsigntest.PDF(1), false)
	content := "BT /F1 24 Tf 72 720 Td (Page 1 now says something else) Tj ET"
	changed := appendUpdate(t, first, 5, fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(content), content))
	roots, rev := caOf(t, a)
	v, err := Verify(changed, roots, rev)
	if err != nil || v.Unchanged || v.Trusted || !v.Signatures[0].Intact || v.Signatures[0].WholeFile {
		t.Fatalf("unsigned change = %+v %v", v, err)
	}
	bob := Identity{UserID: 8, Username: "bob", DisplayName: "Bob", Server: "nas.example"}
	both, _ := signWith(t, a, bob, changed, false)
	roots, rev = caOf(t, a)
	v, err = Verify(both, roots, rev)
	if err != nil || len(v.Signatures) != 2 || !v.Unchanged {
		t.Fatalf("two signatures = %+v %v", v, err)
	}
	if v.Signatures[0].Username != "cade" || v.Signatures[0].WholeFile || !v.Signatures[0].Intact || v.Signatures[1].Username != "bob" || !v.Signatures[1].WholeFile {
		t.Fatalf("signatures = %+v", v.Signatures)
	}
	if v.Signatures[0].CoveredBytes >= v.Signatures[1].CoveredBytes {
		t.Fatal("not oldest first")
	}
}

// A certificate this server's CA issued, but not a signing certificate of
// its profile (no document signing usage), isn't this server's signature.
func TestOnlySigningProfileCounts(t *testing.T) {
	a := testAuthority(t)
	_, _ = a.Cert(cade, true)
	kb, _ := os.ReadFile(filepath.Join(a.Dir, caKeyFile))
	caKey, _ := decodeKey(kb)
	cb, _ := os.ReadFile(filepath.Join(a.Dir, caCertFile))
	ca, _ := ParseCertPEM(string(cb))
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(77), Subject: pkix.Name{CommonName: "Not a signer"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &k.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	out, err := SignPDF(Request{PDF: docsigntest.PDF(1), Cert: leaf, CA: ca, Signer: k, Time: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	v, _ := Verify(out, []*x509.Certificate{ca}, nil)
	if v.Signatures[0].Trust != TrustOther || !v.Signatures[0].Intact || v.Trusted {
		t.Fatalf("non-profile certificate = %+v", v.Signatures[0])
	}
}

func TestRevokeIssuedBefore(t *testing.T) {
	a := testAuthority(t)
	r, _ := a.Cert(cade, true)
	if _, err := a.RevokeIssuedBefore(cade.UserID, "gone", time.Now().Add(-time.Hour)); !errors.Is(err, ErrNoCert) {
		t.Fatalf("a certificate issued after the cutoff was revoked: %v", err)
	}
	out, err := a.RevokeIssuedBefore(cade.UserID, "gone", time.Now().Add(time.Minute))
	if err != nil || len(out) != 1 || out[0].Serial != r.Cert.Serial {
		t.Fatalf("revoke = %+v %v", out, err)
	}
	if _, err := a.RevokeIssuedBefore(cade.UserID, "gone", time.Time{}); !errors.Is(err, ErrBadArgs) {
		t.Fatal("no cutoff accepted")
	}
}
