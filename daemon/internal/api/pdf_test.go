package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"image"
	"image/color"
	"image/png"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/docsign"
	"github.com/hardyos/hardyos/daemon/internal/docsign/docsigntest"
	"github.com/hardyos/hardyos/daemon/internal/events"
	"github.com/hardyos/hardyos/daemon/internal/jobs"
	"github.com/hardyos/hardyos/daemon/internal/priv"
	"github.com/hardyos/hardyos/daemon/internal/store"
	"net/http/httptest"
)

// newPDFEnv is the files environment plus a real hardyd-priv with the
// document signing operations on a temporary socket. cade and bob are
// administrators (so both can use files); kid is a local account.
func newPDFEnv(t *testing.T) (*fakeFiles, *client, *client, *client) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	fk := &fakeFiles{
		dirs:     map[string]string{"media": t.TempDir(), "docs": t.TempDir()},
		readOnly: map[string]bool{"docs": true},
		recycle:  map[string]bool{},
	}
	sock := filepath.Join(t.TempDir(), "priv.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ps := &priv.Server{AllowedUIDs: []uint32{uint32(os.Getuid())}}
	priv.RegisterDocSign(ps, &docsign.Authority{Dir: filepath.Join(t.TempDir(), "docsign"), KeyBits: 2048})
	go func() { _ = ps.Serve(ctx, ln) }()
	broker := events.NewBroker()
	m := &jobs.Manager{DB: db, Events: broker}
	RegisterFileJobs(m, fk)
	pc := priv.NewClient(sock)
	registerDocSignJobs(m, pc)
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(Config{DB: db, Jobs: m, Events: broker, Files: fk, Priv: pc, Insecure: true}))
	t.Cleanup(func() {
		srv.Close()
		cancel()
		m.Wait()
		db.Close()
	})
	env := &testEnv{srv: srv, db: db, broker: broker}
	cade := env.client(t)
	cade.do("POST", "/api/v1/setup/admin", map[string]string{"username": "cade", "password": "supersecret1"}, nil)
	cade.do("POST", "/api/v1/users", map[string]string{"username": "bob", "password": "bobpassword1", "role": "admin"}, nil)
	cade.do("POST", "/api/v1/users", map[string]string{"username": "kid", "password": "kidpassword1", "role": "user"}, nil)
	bob := env.client(t)
	bob.do("POST", "/api/v1/auth/login", map[string]string{"username": "bob", "password": "bobpassword1"}, nil)
	kid := env.client(t)
	kid.do("POST", "/api/v1/auth/login", map[string]string{"username": "kid", "password": "kidpassword1"}, nil)
	return fk, cade, bob, kid
}

func sigImage() string {
	img := image.NewNRGBA(image.Rect(0, 0, 120, 40))
	for x := 5; x < 115; x++ {
		img.Set(x, 20+(x%10)-5, color.NRGBA{0, 0, 90, 255})
	}
	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func TestPDFSigningAPI(t *testing.T) {
	fk, cade, bob, kid := newPDFEnv(t)
	media := fk.dirs["media"]
	if err := os.WriteFile(filepath.Join(media, "contract.pdf"), docsigntest.PDF(2), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fk.dirs["docs"], "policy.pdf"), docsigntest.PDF(1), 0o644); err != nil {
		t.Fatal(err)
	}
	var e ErrorResponse

	// Saved signatures are per person.
	var saved PDFSavedSignature
	if code := cade.do("POST", "/api/v1/pdf/signatures", PDFSignatureAddRequest{Name: "My signature", Kind: "drawn", Image: sigImage()}, &saved); code != 201 || saved.ID == 0 || saved.Width != 120 {
		t.Fatalf("save = %d %+v", code, saved)
	}
	if code := cade.do("POST", "/api/v1/pdf/signatures", PDFSignatureAddRequest{Name: "x", Kind: "drawn", Image: base64.StdEncoding.EncodeToString([]byte("GIF89a"))}, &e); code != 400 {
		t.Fatalf("a GIF was saved: %d", code)
	}
	var list PDFSavedSignatures
	if code := bob.do("GET", "/api/v1/pdf/signatures", nil, &list); code != 200 || len(list.Signatures) != 0 {
		t.Fatalf("bob sees %d %+v", code, list)
	}
	img := "/api/v1/pdf/signatures/" + strconv.FormatInt(saved.ID, 10)
	if res, body := cade.send("GET", img+"/image", nil, nil); res.StatusCode != 200 || !bytes.HasPrefix(body, []byte("\x89PNG")) {
		t.Fatalf("own image = %d", res.StatusCode)
	}
	if res, _ := bob.send("GET", img+"/image", nil, nil); res.StatusCode != 404 {
		t.Fatalf("bob read cade's signature: %d", res.StatusCode)
	}
	if code := bob.do("DELETE", img, nil, nil); code != 404 {
		t.Fatalf("bob deleted cade's signature: %d", code)
	}

	sign := PDFSignRequest{Share: "media", Path: "contract.pdf", SignatureID: saved.ID, Reason: "Agreed",
		Placement: &docsign.Placement{Page: 2, X: 300, Y: 80, Width: 200, Height: 80}}

	// Re-authentication first.
	if code := cade.do("POST", "/api/v1/pdf/sign", sign, &e); code != 401 || e.Code != "reauth_required" {
		t.Fatalf("sign without re-auth = %d %+v", code, e)
	}
	if code := cade.do("POST", "/api/v1/pdf/reauth", PDFReauthRequest{Password: "wrong-password"}, &e); code != 401 {
		t.Fatalf("wrong password = %d", code)
	}
	if code := cade.do("POST", "/api/v1/pdf/reauth", PDFReauthRequest{Code: "123456"}, &e); code == 200 {
		t.Fatal("a code was accepted without two-factor sign-in")
	}
	var ra PDFReauthResponse
	if code := cade.do("POST", "/api/v1/pdf/reauth", PDFReauthRequest{Password: "supersecret1"}, &ra); code != 200 || ra.Until.IsZero() {
		t.Fatalf("re-auth = %d", code)
	}
	// Cade's re-authentication doesn't let bob sign.
	bobSign := sign
	bobSign.SignatureID = 0
	bobSign.Image = sigImage()
	if code := bob.do("POST", "/api/v1/pdf/sign", bobSign, &e); code != 401 || e.Code != "reauth_required" {
		t.Fatalf("bob signed on cade's re-auth: %d %+v", code, e)
	}
	if code := bob.do("POST", "/api/v1/pdf/reauth", PDFReauthRequest{Password: "bobpassword1"}, nil); code != 200 {
		t.Fatal("bob re-auth")
	}
	// Bob can't use cade's saved signature.
	if code := bob.do("POST", "/api/v1/pdf/sign", sign, &e); code != 404 {
		t.Fatalf("bob used cade's saved signature: %d %+v", code, e)
	}

	// Save-as names stay in the folder.
	for _, bad := range []string{"../escape.pdf", "sub/x.pdf", "x.txt", ".hardyos-upload-x.pdf", "..", ".hidden.pdf"} {
		req := sign
		req.Name = bad
		if code := cade.do("POST", "/api/v1/pdf/sign", req, &e); code != 400 {
			t.Errorf("name %q = %d", bad, code)
		}
	}

	var out PDFSignResponse
	if code := cade.do("POST", "/api/v1/pdf/sign", sign, &out); code != 200 || out.Path != "contract (signed).pdf" || out.Entry == nil {
		t.Fatalf("sign = %d %+v", code, out)
	}
	orig, _ := os.ReadFile(filepath.Join(media, "contract.pdf"))
	if !bytes.Equal(orig, docsigntest.PDF(2)) {
		t.Fatal("the original changed")
	}
	if code := cade.do("POST", "/api/v1/pdf/sign", sign, &out); code != 200 || out.Path != "contract (signed 2).pdf" {
		t.Fatalf("second copy = %d %+v", code, out)
	}

	var v PDFVerifyResponse
	if code := bob.do("GET", "/api/v1/pdf/verify?"+q("share", "media", "path", "contract (signed).pdf"), nil, &v); code != 200 || !v.Signed || !v.Unchanged ||
		v.Signatures[0].Trust != docsign.TrustThisServer || v.Signatures[0].Username != "cade" {
		t.Fatalf("verify = %d %+v", code, v)
	}
	// One byte changed on disk: no longer unchanged.
	signedPath := filepath.Join(media, "contract (signed).pdf")
	b, _ := os.ReadFile(signedPath)
	i := bytes.Index(b, []byte("Page 1 of"))
	b[i+5] = '7'
	_ = os.WriteFile(signedPath, b, 0o644)
	if code := cade.do("GET", "/api/v1/pdf/verify?"+q("share", "media", "path", "contract (signed).pdf"), nil, &v); code != 200 || v.Unchanged || v.Signatures[0].Intact {
		t.Fatalf("tampered = %d %+v", code, v)
	}
	if code := cade.do("GET", "/api/v1/pdf/verify?"+q("share", "media", "path", "contract.pdf"), nil, &v); code != 200 || v.Signed {
		t.Fatalf("unsigned = %d %+v", code, v)
	}
	// Local accounts without files can't read anything.
	if code := kid.do("GET", "/api/v1/pdf/verify?"+q("share", "media", "path", "contract.pdf"), nil, &e); code != 403 {
		t.Fatalf("kid verify = %d", code)
	}

	// Read-only folder: no overwrite, and no new file there either.
	ro := PDFSignRequest{Share: "docs", Path: "policy.pdf", SaveAs: "overwrite"}
	if code := cade.do("POST", "/api/v1/pdf/sign", ro, &e); code != 403 {
		t.Fatalf("overwrite read-only = %d %+v", code, e)
	}
	ro.SaveAs = "new"
	if code := cade.do("POST", "/api/v1/pdf/sign", ro, &e); code != 403 {
		t.Fatalf("new file in read-only = %d %+v", code, e)
	}
	// Overwrite where allowed (invisible signature).
	if code := cade.do("POST", "/api/v1/pdf/sign", PDFSignRequest{Share: "media", Path: "contract.pdf", SaveAs: "overwrite"}, &out); code != 200 || out.Path != "contract.pdf" {
		t.Fatalf("overwrite = %d %+v", code, out)
	}
	if left, _ := filepath.Glob(filepath.Join(media, ".hardyos-upload*")); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}

	// Certificates: the person sees their own; administrators list, revoke and reissue.
	var mine PDFMyCertificate
	if code := cade.do("GET", "/api/v1/pdf/certificate", nil, &mine); code != 200 || mine.Certificate == nil || mine.Certificate.State != "active" || mine.CA == nil {
		t.Fatalf("mine = %d %+v", code, mine)
	}
	var none PDFMyCertificate
	if code := kid.do("GET", "/api/v1/pdf/certificate", nil, &none); code != 200 || none.Certificate != nil || none.CA == nil {
		t.Fatalf("kid's = %d %+v", code, none)
	}
	if code := kid.do("GET", "/api/v1/pdf/certificates", nil, &e); code != 403 {
		t.Fatalf("kid lists certificates: %d", code)
	}
	var certs PDFCertificates
	if code := bob.do("GET", "/api/v1/pdf/certificates", nil, &certs); code != 200 || len(certs.Certificates) != 1 || certs.Certificates[0].Username != "cade" || certs.CA == nil {
		t.Fatalf("list = %d %+v", code, certs)
	}
	cadeID := strconv.FormatInt(certs.Certificates[0].UserID, 10)
	if code := bob.do("POST", "/api/v1/pdf/certificates/"+cadeID+"/revoke", PDFCertConfirm{Confirm: "bob"}, &e); code != 400 || e.Code != "confirm_required" {
		t.Fatalf("revoke unconfirmed = %d %+v", code, e)
	}
	var acc struct {
		Job struct {
			ID string `json:"id"`
		} `json:"job"`
	}
	if code := bob.do("POST", "/api/v1/pdf/certificates/"+cadeID+"/revoke", PDFCertConfirm{Confirm: "cade"}, &acc); code != 202 {
		t.Fatalf("revoke = %d", code)
	}
	if j := waitJob(t, bob, acc.Job.ID); j["state"] != "succeeded" {
		t.Fatalf("revoke job = %+v", j)
	}
	// Nothing left to revoke: refused, and audited.
	if code := bob.do("POST", "/api/v1/pdf/certificates/"+cadeID+"/revoke", PDFCertConfirm{Confirm: "cade"}, &e); code != 404 {
		t.Fatalf("second revoke = %d", code)
	}
	// A revoked certificate's signatures are flagged, whatever time they claim.
	if code := cade.do("GET", "/api/v1/pdf/verify?"+q("share", "media", "path", "contract (signed 2).pdf"), nil, &v); code != 200 || v.Signatures[0].RevokedAt == nil ||
		v.Signatures[0].Trust != docsign.TrustRevoked || v.Trusted {
		t.Fatalf("signed before revocation = %+v", v)
	}
	if code := bob.do("POST", "/api/v1/pdf/certificates/"+cadeID+"/reissue", PDFCertConfirm{Confirm: "cade"}, &acc); code != 202 {
		t.Fatalf("reissue = %d", code)
	}
	j := waitJob(t, bob, acc.Job.ID)
	if j["state"] != "succeeded" {
		t.Fatalf("reissue job = %+v", j)
	}
	if code := bob.do("GET", "/api/v1/pdf/certificates", nil, &certs); code != 200 || certs.Certificates[0].State != "active" {
		t.Fatalf("after reissue = %+v", certs)
	}
	// Signing goes on with the new certificate.
	if code := cade.do("POST", "/api/v1/pdf/sign", sign, &out); code != 200 || out.Serial != certs.Certificates[0].Serial {
		t.Fatalf("after reissue = %d %+v", code, out)
	}
	if !strings.HasSuffix(out.Path, ".pdf") {
		t.Fatal(out.Path)
	}

	// Deleting an account revokes its signing certificate.
	if code := bob.do("POST", "/api/v1/pdf/sign", bobSign, &out); code != 200 {
		t.Fatalf("bob signs = %d", code)
	}
	var bobID int64
	bob.do("GET", "/api/v1/pdf/certificate", nil, &mine)
	bobID = mine.Certificate.UserID
	if code := cade.do("DELETE", "/api/v1/users/"+strconv.FormatInt(bobID, 10), nil, nil); code != 204 {
		t.Fatalf("delete bob = %d", code)
	}
	waitFor(t, "bob's certificate revoked", func() bool {
		cade.do("GET", "/api/v1/pdf/certificates", nil, &certs)
		for _, c := range certs.Certificates {
			if c.Username == "bob" {
				return c.State == "revoked"
			}
		}
		return false
	})
	// The account is gone, but its certificates can still be found by id.
	if code := cade.do("POST", "/api/v1/pdf/certificates/"+strconv.FormatInt(bobID, 10)+"/revoke", PDFCertConfirm{Confirm: "bob"}, &e); code != 404 || !strings.Contains(e.Message, "no active") {
		t.Fatalf("revoke for a deleted account = %d %+v", code, e)
	}
}

func TestPDFStepUpWindow(t *testing.T) {
	var p pdfStepUps
	p.grant("tok-a", 1, time.Now().Add(time.Minute))
	p.grant("tok-old", 1, time.Now().Add(-time.Second))
	if _, ok := p.fresh("tok-a", 1); !ok {
		t.Fatal("fresh re-auth not seen")
	}
	if _, ok := p.fresh("tok-a", 2); ok {
		t.Fatal("another account used the session's re-auth")
	}
	if _, ok := p.fresh("tok-b", 1); ok {
		t.Fatal("another session used the re-auth")
	}
	if _, ok := p.fresh("tok-old", 1); ok {
		t.Fatal("an expired re-auth counted")
	}
}

// With an authenticator app, the signing re-authentication needs a code;
// from outside, wrong tries also count in the public buckets.
func TestPDFReauthNeedsCodeWithTwoFactor(t *testing.T) {
	e := newMFAEnv(t)
	cade := e.admin
	e.totp.enroll(t, "cade")
	e.login(t, cade, "", "cade", "supersecret1")
	var er ErrorResponse
	if code := cade.do("POST", "/api/v1/pdf/reauth", PDFReauthRequest{Password: "supersecret1"}, &er); code != 401 || er.Code != "code_required" {
		t.Fatalf("password alone with two-factor = %d %+v", code, er)
	}
	if code := cade.do("POST", "/api/v1/pdf/reauth", PDFReauthRequest{Code: e.totp.code(t, "cade")}, nil); code != 200 {
		t.Fatalf("code = %d", code)
	}
	// Outside: wrong codes slow down in the public buckets too.
	limited := false
	for i := 0; i < 12 && !limited; i++ {
		code := doFrom(cade, outsideIP, "POST", "/api/v1/pdf/reauth", PDFReauthRequest{Code: "000000"}, &er)
		limited = code == 429
	}
	if !limited {
		t.Fatal("wrong codes from outside were never slowed down")
	}
}
