package docsign

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/digitorus/pdf"
	"github.com/digitorus/pkcs7"
)

// Trust levels a signature can have.
const (
	// TrustThisServer: made with a certificate this server's document
	// signing CA issued, not revoked when it signed.
	TrustThisServer = "this_server"
	// TrustRevoked: this server's certificate, revoked before the signing.
	TrustRevoked = "revoked"
	// TrustOther: a valid signature, but not by this server.
	TrustOther = "other"
	// TrustInvalid: the signature doesn't match the bytes it covers.
	TrustInvalid = "invalid"
)

// Signature is one signature found in a PDF.
type Signature struct {
	Name     string     `json:"name"`
	Username string     `json:"username,omitempty"`
	Server   string     `json:"server,omitempty"`
	Issuer   string     `json:"issuer"`
	Serial   string     `json:"serial"`
	SignedAt *time.Time `json:"signedAt,omitempty"`
	Reason   string     `json:"reason,omitempty"`
	Location string     `json:"location,omitempty"`
	// Intact: the signature matches the bytes it covers.
	Intact bool `json:"intact"`
	// WholeFile: it covers the file up to its end (nothing was added
	// after it was made).
	WholeFile bool       `json:"wholeFile"`
	Trust     string     `json:"trust"`
	RevokedAt *time.Time `json:"revokedAt,omitempty"`
	Problem   string     `json:"problem,omitempty"`
}

// Verification is what a PDF's signatures say.
type Verification struct {
	Signed     bool        `json:"signed"`
	Signatures []Signature `json:"signatures"`
	// Unchanged: the last signature is intact and covers the whole file.
	Unchanged bool `json:"unchanged"`
}

// MaxSignatures bounds how many signatures are checked in one file.
const MaxSignatures = 50

var oidSigningTime = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}

// Verify checks every signature in b. ca is this server's document
// signing CA (nil: nothing is this server's); revoked maps the serials of
// revoked certificates to when.
func Verify(b []byte, ca *x509.Certificate, revoked map[string]time.Time) (v *Verification, err error) {
	if len(b) > MaxPDFBytes {
		return nil, fmt.Errorf("%w: over %d MB", ErrNotPDF, MaxPDFBytes>>20)
	}
	defer func() {
		if r := recover(); r != nil {
			v, err = nil, fmt.Errorf("%w: %v", ErrNotPDF, r)
		}
	}()
	size := int64(len(b))
	rdr, err := pdf.NewReader(bytes.NewReader(b), size)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotPDF, err)
	}
	v = &Verification{Signatures: []Signature{}}
	type found struct {
		end int64
		sig Signature
	}
	var all []found
	seen := map[string]bool{}
	for _, x := range rdr.Xref() {
		if len(all) >= MaxSignatures {
			break
		}
		obj := rdr.Resolve(x.Ptr(), x.Ptr())
		if obj.Kind() != pdf.Dict || obj.Key("ByteRange").Kind() != pdf.Array || obj.Key("Contents").Kind() != pdf.String {
			continue
		}
		if f := obj.Key("Filter").Name(); f != "Adobe.PPKLite" && f != "" {
			continue
		}
		br := obj.Key("ByteRange")
		if br.Len() != 4 {
			continue
		}
		r := [4]int64{br.Index(0).Int64(), br.Index(1).Int64(), br.Index(2).Int64(), br.Index(3).Int64()}
		key := fmt.Sprint(r)
		if seen[key] {
			continue
		}
		seen[key] = true
		sig, end := check(b, r, obj, ca, revoked)
		all = append(all, found{end, sig})
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].end < all[j].end })
	for _, f := range all {
		v.Signatures = append(v.Signatures, f.sig)
	}
	if n := len(v.Signatures); n > 0 {
		v.Signed = true
		last := v.Signatures[n-1]
		v.Unchanged = last.Intact && last.WholeFile
	}
	return v, nil
}

func check(b []byte, r [4]int64, obj pdf.Value, ca *x509.Certificate, revoked map[string]time.Time) (Signature, int64) {
	size := int64(len(b))
	sig := Signature{Trust: TrustInvalid, Reason: obj.Key("Reason").Text(), Location: obj.Key("Location").Text(), Name: obj.Key("Name").Text()}
	end := r[2] + r[3]
	if r[0] != 0 || r[1] <= 0 || r[2] <= r[1] || r[3] < 0 || end > size || r[1] > size {
		sig.Problem = "the signature's byte range is malformed"
		return sig, end
	}
	// The gap must hold exactly the hex Contents: <...>.
	if b[r[1]] != '<' || b[r[2]-1] != '>' {
		sig.Problem = "the signature's byte range doesn't exclude only the signature"
		return sig, end
	}
	gap := b[r[1]+1 : r[2]-1]
	der := make([]byte, hex.DecodedLen(len(gap)))
	if _, err := hex.Decode(der, gap); err != nil {
		sig.Problem = "the signature's byte range doesn't exclude only the signature"
		return sig, end
	}
	sig.WholeFile = end == size || onlyWhitespace(b[end:])
	p7, err := pkcs7.Parse(bytes.TrimRight(der, "\x00"))
	if err != nil {
		p7, err = pkcs7.Parse(der)
	}
	if err != nil {
		sig.Problem = "the signature can't be read"
		return sig, end
	}
	content := make([]byte, 0, r[1]+r[3])
	content = append(content, b[:r[1]]...)
	content = append(content, b[r[2]:end]...)
	p7.Content = content
	signer := p7.GetOnlySigner()
	if signer == nil {
		sig.Problem = "the signature has no single signer"
		return sig, end
	}
	sig.Issuer = signer.Issuer.CommonName
	sig.Serial = hex.EncodeToString(signer.SerialNumber.Bytes())
	if cn := signer.Subject.CommonName; cn != "" {
		sig.Name = cn
	}
	for _, n := range signer.Subject.Names {
		if n.Type.Equal(OIDUserID) {
			if s, ok := n.Value.(string); ok {
				sig.Username = s
			}
		}
	}
	if len(signer.Subject.OrganizationalUnit) > 0 {
		sig.Server = signer.Subject.OrganizationalUnit[0]
	}
	var st time.Time
	if err := p7.UnmarshalSignedAttribute(oidSigningTime, &st); err == nil && !st.IsZero() {
		st = st.UTC()
		sig.SignedAt = &st
	}
	if err := p7.Verify(); err != nil {
		sig.Problem = "the document was changed after it was signed, or the signature is damaged"
		return sig, end
	}
	sig.Intact = true
	sig.Trust = TrustOther
	if ca != nil {
		at := time.Now()
		if sig.SignedAt != nil {
			at = *sig.SignedAt
		}
		roots := x509.NewCertPool()
		roots.AddCert(ca)
		_, err := signer.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
		if err == nil {
			sig.Trust = TrustThisServer
			if t, ok := revoked[sig.Serial]; ok {
				rt := t
				sig.RevokedAt = &rt
				if sig.SignedAt == nil || !sig.SignedAt.Before(t) {
					sig.Trust = TrustRevoked
				}
			}
		}
	}
	return sig, end
}

func onlyWhitespace(b []byte) bool {
	return len(bytes.TrimSpace(b)) == 0
}

// ErrUnsigned: the PDF has no signatures.
var ErrUnsigned = errors.New("this PDF isn't signed")
