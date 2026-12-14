package docsign

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/digitorus/pdf"
	"github.com/digitorus/pdfsign/revocation"
	"github.com/digitorus/pdfsign/sign"
)

// MaxPDFBytes bounds the PDFs the server parses, signs or verifies.
const MaxPDFBytes = 64 << 20

// RemoteSigner is a crypto.Signer whose private key stays elsewhere: Fn
// signs one SHA-256 digest (in production a call to hardyd-priv's
// docsign.sign for one person's current certificate).
type RemoteSigner struct {
	Ctx context.Context
	Pub crypto.PublicKey
	Fn  func(ctx context.Context, digest []byte) ([]byte, error)
}

// Public implements crypto.Signer.
func (r *RemoteSigner) Public() crypto.PublicKey { return r.Pub }

// Sign implements crypto.Signer for SHA-256 digests only.
func (r *RemoteSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.SHA256 || len(digest) != sha256.Size {
		return nil, errors.New("docsign: only SHA-256 digests are signed")
	}
	return r.Fn(r.Ctx, digest)
}

// Placement is where the visible stamp goes, in PDF points on a 1-based
// page (origin bottom left, as in the page's own coordinates).
type Placement struct {
	Page   int     `json:"page"`
	X      float64 `json:"x"`
	Y      float64 `json:"y"`
	Width  float64 `json:"width"`
	Height float64 `json:"height"`
}

// Request is one signing.
type Request struct {
	PDF       []byte
	Cert      *x509.Certificate
	CA        *x509.Certificate
	Signer    crypto.Signer
	Name      string // the signer's name in the signature dictionary
	Reason    string
	Location  string
	Contact   string
	Time      time.Time
	Placement *Placement // nil: an invisible signature
	StampPNG  []byte     // the visible stamp's image (with Placement)
}

// PDFSafe makes text safe for the signing library's PDF strings. It
// escapes parentheses and backslashes only in ASCII text; text with other
// characters is written as UTF-16 between parentheses unescaped, so any
// character whose UTF-16 bytes include '(' ')' '\\' or a line break (ASCII
// punctuation among accented letters, some CJK) could end the string and
// write into the signature dictionary. Those become '?'; control
// characters go.
func PDFSafe(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	ascii := true
	for _, r := range s {
		if r >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return s
	}
	bad := func(b byte) bool { return b == '(' || b == ')' || b == '\\' || b == '\r' || b == '\n' }
	return strings.Map(func(r rune) rune {
		for _, u := range utf16.Encode([]rune{r}) {
			if bad(byte(u>>8)) || bad(byte(u)) {
				return '?'
			}
		}
		return r
	}, s)
}

// ErrNotPDF is returned for input that doesn't parse as a PDF.
var ErrNotPDF = errors.New("this file isn't a PDF that can be signed")

// PageCount opens the PDF and counts its pages (within MaxPDFBytes).
func PageCount(b []byte) (n int, err error) {
	defer func() {
		if r := recover(); r != nil {
			n, err = 0, ErrNotPDF
		}
	}()
	rdr, err := pdf.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return 0, ErrNotPDF
	}
	return rdr.NumPage(), nil
}

// SignPDF adds the visible stamp and the detached PKCS#7 signature in one
// incremental update, so the stamp is covered by the signature.
func SignPDF(req Request) (out []byte, err error) {
	if len(req.PDF) == 0 || len(req.PDF) > MaxPDFBytes {
		return nil, fmt.Errorf("%w (empty or over %d MB)", ErrNotPDF, MaxPDFBytes>>20)
	}
	// The PDF parser panics on some malformed input: that's a bad file,
	// not a crash.
	defer func() {
		if r := recover(); r != nil {
			out, err = nil, fmt.Errorf("%w: %v", ErrNotPDF, r)
		}
	}()
	rdr, err := pdf.NewReader(bytes.NewReader(req.PDF), int64(len(req.PDF)))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotPDF, err)
	}
	if rdr.Trailer().Key("Encrypt").Kind() != pdf.Null {
		return nil, fmt.Errorf("%w: it's encrypted", ErrNotPDF)
	}
	data := sign.SignData{
		Signature: sign.SignDataSignature{
			CertType: sign.ApprovalSignature,
			Info: sign.SignDataSignatureInfo{
				Name: PDFSafe(req.Name), Reason: PDFSafe(req.Reason), Location: PDFSafe(req.Location), ContactInfo: PDFSafe(req.Contact), Date: req.Time,
			},
		},
		Signer:            req.Signer,
		DigestAlgorithm:   crypto.SHA256,
		Certificate:       req.Cert,
		CertificateChains: [][]*x509.Certificate{{req.Cert, req.CA}},
		// No revocation lookups: the certificates name no OCSP or CRL
		// addresses, and signing never reaches out to the network.
		RevocationFunction: func(*x509.Certificate, *x509.Certificate, *revocation.InfoArchival) error { return nil },
	}
	if p := req.Placement; p != nil {
		pages := rdr.NumPage()
		if p.Page < 1 || p.Page > pages || p.Width < 8 || p.Height < 8 || p.Width > 2000 || p.Height > 2000 || p.X < -5000 || p.Y < -5000 || p.X > 20000 || p.Y > 20000 {
			return nil, fmt.Errorf("%w: the stamp's page or size", ErrBadArgs)
		}
		if len(req.StampPNG) == 0 {
			return nil, fmt.Errorf("%w: no stamp image", ErrBadArgs)
		}
		data.Appearance = sign.Appearance{
			Visible: true, Page: uint32(p.Page),
			LowerLeftX: p.X, LowerLeftY: p.Y, UpperRightX: p.X + p.Width, UpperRightY: p.Y + p.Height,
			Image: req.StampPNG,
		}
	}
	var buf bytes.Buffer
	if err := sign.Sign(bytes.NewReader(req.PDF), &buf, rdr, int64(len(req.PDF)), data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
