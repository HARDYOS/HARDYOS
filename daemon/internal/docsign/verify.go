package docsign

import (
	"bytes"
	"crypto"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"time"

	"github.com/digitorus/pdf"
)

// Trust levels a signature can have.
const (
	// TrustThisServer: made with a certificate this server's document
	// signing CA (now or before a restore) issued, not revoked.
	TrustThisServer = "this_server"
	// TrustRevoked: this server's certificate, revoked since (whatever
	// signing time the signature claims: there's no timestamp authority).
	TrustRevoked = "revoked"
	// TrustOther: a valid signature, but not by this server.
	TrustOther = "other"
	// TrustInvalid: the signature doesn't match the bytes it covers.
	TrustInvalid = "invalid"
)

// Signature is one signature found in a PDF.
type Signature struct {
	// Name is the subject the certificate claims (attacker-chosen unless
	// Trust is this_server or revoked).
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
	// CoveredBytes is how much of the file it covers (the end of its range).
	CoveredBytes int64 `json:"coveredBytes"`
}

// Verification is what a PDF's signatures say, oldest first.
type Verification struct {
	Signed     bool        `json:"signed"`
	Signatures []Signature `json:"signatures"`
	// Unchanged: the newest signature is intact and covers the whole file.
	Unchanged bool `json:"unchanged"`
	// Trusted: every signature is intact and this server's (not revoked),
	// and the newest covers the whole file. Only then is it shown green.
	Trusted bool `json:"trusted"`
}

// MaxSignatures bounds how many signatures are checked in one file.
const MaxSignatures = 20

// MaxSignatureBytes bounds one signature's CMS structure.
const MaxSignatureBytes = 256 << 10

var (
	oidSigningTime   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}
	oidMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidRSA           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidSHA1WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}
	oidSHA256WithRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidSHA384WithRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	oidSHA512WithRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}
	oidECPublicKey   = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidECDSASHA256   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidECDSASHA384   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	oidECDSASHA512   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
	oidSHA1          = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSHA256        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
)

// The CMS structures, just as far as a detached signature needs them.
type cmsContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

type cmsSignedData struct {
	Version          int
	DigestAlgorithms asn1.RawValue
	ContentInfo      asn1.RawValue
	Certificates     asn1.RawValue   `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue   `asn1:"optional,tag:1"`
	SignerInfos      []cmsSignerInfo `asn1:"set"`
}

type cmsIssuerAndSerial struct {
	Issuer asn1.RawValue
	Serial *big.Int
}

type cmsSignerInfo struct {
	Version            int
	IssuerAndSerial    cmsIssuerAndSerial
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
	UnsignedAttrs      asn1.RawValue `asn1:"optional,tag:1"`
}

type cmsAttribute struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue `asn1:"set"`
}

// Verify checks every signature in b. roots are this server's document
// signing CAs (the current one and those from before a restore); revoked
// maps revoked serials to when.
func Verify(b []byte, roots []*x509.Certificate, revoked map[string]time.Time) (v *Verification, err error) {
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
	pool := x509.NewCertPool()
	for _, c := range roots {
		if c != nil {
			pool.AddCert(c)
		}
	}
	v = &Verification{Signatures: []Signature{}}
	seen := map[[4]int64]bool{}
	for _, x := range rdr.Xref() {
		if len(v.Signatures) >= MaxSignatures {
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
		if seen[r] {
			continue
		}
		seen[r] = true
		v.Signatures = append(v.Signatures, check(b, r, obj, pool, len(roots) > 0, revoked))
	}
	sort.SliceStable(v.Signatures, func(i, j int) bool { return v.Signatures[i].CoveredBytes < v.Signatures[j].CoveredBytes })
	if n := len(v.Signatures); n > 0 {
		v.Signed = true
		last := v.Signatures[n-1]
		v.Unchanged = last.Intact && last.WholeFile
		v.Trusted = v.Unchanged
		for _, s := range v.Signatures {
			if !s.Intact || s.Trust != TrustThisServer || s.RevokedAt != nil {
				v.Trusted = false
			}
		}
	}
	return v, nil
}

func check(b []byte, r [4]int64, obj pdf.Value, pool *x509.CertPool, haveRoots bool, revoked map[string]time.Time) Signature {
	size := int64(len(b))
	sig := Signature{Trust: TrustInvalid, Reason: clipped(obj.Key("Reason").Text()), Location: clipped(obj.Key("Location").Text()), Name: clipped(obj.Key("Name").Text())}
	end := r[2] + r[3]
	sig.CoveredBytes = end
	if r[0] != 0 || r[1] <= 0 || r[2] <= r[1] || r[3] < 0 || r[2] > size || r[3] > size || end > size || r[1] >= size {
		sig.Problem = "the signature's byte range is malformed"
		sig.CoveredBytes = 0
		return sig
	}
	// The gap must hold exactly the hex Contents: <...>.
	if b[r[1]] != '<' || b[r[2]-1] != '>' || r[2]-r[1]-2 > 2*MaxSignatureBytes {
		sig.Problem = "the signature's byte range doesn't exclude only the signature"
		return sig
	}
	gap := b[r[1]+1 : r[2]-1]
	der := make([]byte, hex.DecodedLen(len(gap)))
	if _, err := hex.Decode(der, gap); err != nil {
		sig.Problem = "the signature's byte range doesn't exclude only the signature"
		return sig
	}
	sig.WholeFile = end == size || len(bytes.TrimSpace(b[end:])) == 0
	cert, attrs, err := checkCMS(der, func(h crypto.Hash) []byte {
		// Hashed in place: the covered bytes are never copied.
		d := h.New()
		d.Write(b[:r[1]])
		d.Write(b[r[2]:end])
		return d.Sum(nil)
	})
	if cert != nil {
		sig.Issuer = clipped(cert.Issuer.CommonName)
		sig.Serial = hex.EncodeToString(cert.SerialNumber.Bytes())
		if cn := cert.Subject.CommonName; cn != "" {
			sig.Name = clipped(cn)
		}
		for _, n := range cert.Subject.Names {
			if s, ok := n.Value.(string); ok && n.Type.Equal(OIDUserID) {
				sig.Username = clipped(s)
			}
		}
		if len(cert.Subject.OrganizationalUnit) > 0 {
			sig.Server = clipped(cert.Subject.OrganizationalUnit[0])
		}
	}
	if attrs.signingTime != nil {
		sig.SignedAt = attrs.signingTime
	}
	if err != nil {
		sig.Problem = err.Error()
		return sig
	}
	sig.Intact = true
	sig.Trust = TrustOther
	if haveRoots {
		at := time.Now()
		if sig.SignedAt != nil {
			at = *sig.SignedAt
		}
		chains, err := cert.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
		direct := false
		for _, ch := range chains {
			direct = direct || len(ch) == 2
		}
		switch {
		case err != nil:
		case !direct || cert.IsCA || cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 || !hasOID(cert.UnknownExtKeyUsage, OIDDocumentSigning):
			// Issued by this server's CA but not one of its signing
			// certificates: not this server's signature.
			sig.Problem = "the certificate isn't one of this server's signing certificates"
		default:
			sig.Trust = TrustThisServer
			if t, ok := revoked[sig.Serial]; ok {
				rt := t
				sig.RevokedAt = &rt
				sig.Trust = TrustRevoked
			}
		}
	}
	return sig
}

func clipped(s string) string {
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

type cmsAttrs struct {
	signingTime *time.Time
}

var errDamaged = errors.New("the signature is damaged or in a form this server can't check")

// checkCMS checks a detached CMS SignedData with one signer: the
// messageDigest attribute against digest(hash), and the signature over the
// signed attributes with the signer's certificate (returned).
func checkCMS(der []byte, digest func(crypto.Hash) []byte) (*x509.Certificate, cmsAttrs, error) {
	var attrs cmsAttrs
	var ci cmsContentInfo
	rest, err := asn1.Unmarshal(der, &ci)
	if err != nil || !ci.ContentType.Equal(oidSignedData) || len(bytes.Trim(rest, "\x00")) != 0 {
		return nil, attrs, errDamaged
	}
	var sd cmsSignedData
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil || len(sd.SignerInfos) != 1 {
		return nil, attrs, errDamaged
	}
	certs, err := x509.ParseCertificates(sd.Certificates.Bytes)
	if err != nil || len(certs) == 0 || len(certs) > 10 {
		return nil, attrs, errDamaged
	}
	si := sd.SignerInfos[0]
	var cert *x509.Certificate
	for _, c := range certs {
		if bytes.Equal(c.RawIssuer, si.IssuerAndSerial.Issuer.FullBytes) && si.IssuerAndSerial.Serial != nil && c.SerialNumber.Cmp(si.IssuerAndSerial.Serial) == 0 {
			cert = c
		}
	}
	if cert == nil {
		return nil, attrs, errDamaged
	}
	var h crypto.Hash
	switch a := si.DigestAlgorithm.Algorithm; {
	case a.Equal(oidSHA256):
		h = crypto.SHA256
	case a.Equal(oidSHA384):
		h = crypto.SHA384
	case a.Equal(oidSHA512):
		h = crypto.SHA512
	case a.Equal(oidSHA1):
		return cert, attrs, errors.New("the signature uses SHA-1, which isn't trusted")
	default:
		return cert, attrs, errDamaged
	}
	if len(si.SignedAttrs.FullBytes) == 0 {
		return cert, attrs, errDamaged
	}
	var md []byte
	for rest := si.SignedAttrs.Bytes; len(rest) > 0; {
		var a cmsAttribute
		var err error
		if rest, err = asn1.Unmarshal(rest, &a); err != nil {
			return cert, attrs, errDamaged
		}
		switch {
		case a.Type.Equal(oidMessageDigest):
			if _, err := asn1.Unmarshal(a.Values.Bytes, &md); err != nil {
				return cert, attrs, errDamaged
			}
		case a.Type.Equal(oidSigningTime):
			var t time.Time
			if _, err := asn1.Unmarshal(a.Values.Bytes, &t); err == nil {
				t = t.UTC()
				attrs.signingTime = &t
			}
		}
	}
	if subtle.ConstantTimeCompare(md, digest(h)) != 1 {
		return cert, attrs, errors.New("the document was changed after it was signed")
	}
	// The signature is over the signed attributes as a SET.
	signed := bytes.Clone(si.SignedAttrs.FullBytes)
	signed[0] = 0x31
	var alg x509.SignatureAlgorithm
	enc := si.SignatureAlgorithm.Algorithm
	switch {
	case enc.Equal(oidRSA) || enc.Equal(oidSHA256WithRSA) || enc.Equal(oidSHA384WithRSA) || enc.Equal(oidSHA512WithRSA) || enc.Equal(oidSHA1WithRSA):
		alg = map[crypto.Hash]x509.SignatureAlgorithm{crypto.SHA256: x509.SHA256WithRSA, crypto.SHA384: x509.SHA384WithRSA, crypto.SHA512: x509.SHA512WithRSA}[h]
	case enc.Equal(oidECPublicKey) || enc.Equal(oidECDSASHA256) || enc.Equal(oidECDSASHA384) || enc.Equal(oidECDSASHA512):
		alg = map[crypto.Hash]x509.SignatureAlgorithm{crypto.SHA256: x509.ECDSAWithSHA256, crypto.SHA384: x509.ECDSAWithSHA384, crypto.SHA512: x509.ECDSAWithSHA512}[h]
	default:
		return cert, attrs, errDamaged
	}
	if alg == x509.UnknownSignatureAlgorithm {
		return cert, attrs, errDamaged
	}
	if err := cert.CheckSignature(alg, signed, si.Signature); err != nil {
		return cert, attrs, errors.New("the signature doesn't match its certificate")
	}
	return cert, attrs, nil
}
