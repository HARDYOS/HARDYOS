// Package docsign is HardlineOS's document signing: a per-server
// "HardlineOS document signing" certificate authority that issues each
// person a signing certificate on first use (decision 596), PDF signing
// with a visible stamp and a detached PKCS#7 signature in one incremental
// update, and verification of signed PDFs (docs/pdf-tools.md).
//
// The Authority (this file) runs only inside hardyd-priv: the CA key and
// every person's private key live in a root-only folder and never leave
// that process. hardyd builds the PDF and the CMS structure and asks
// hardyd-priv to sign one SHA-256 digest with one named person's current
// key (RemoteSigner).
package docsign

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/hardyos/hardyos/daemon/internal/rootfile"
)

// Validity periods.
const (
	CAValidity   = 20 * 365 * 24 * time.Hour
	UserValidity = 2 * 365 * 24 * time.Hour
	// RenewBefore: a certificate this close to expiring is replaced on
	// the next signing.
	RenewBefore = 30 * 24 * time.Hour
	// MaxCerts bounds the state file (every certificate ever issued is
	// kept so old signatures still verify; revoked ones lose their key).
	MaxCerts = 20000
)

// OID values used in the certificates.
var (
	// OIDDocumentSigning is id-kp-documentSigning (RFC 9336).
	OIDDocumentSigning = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 36}
	// OIDAdobeAuthenticDocuments is Adobe's "Authentic Documents Trust" EKU.
	OIDAdobeAuthenticDocuments = asn1.ObjectIdentifier{1, 2, 840, 113583, 1, 1, 5}
	// OIDUserID is the LDAP uid attribute, holding the username.
	OIDUserID = asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}
)

// Errors the Authority returns.
var (
	ErrNoCert   = errors.New("no signing certificate for this person")
	ErrRevoked  = errors.New("the signing certificate was revoked")
	ErrMismatch = errors.New("the certificate isn't this person's current one")
	ErrBadArgs  = errors.New("bad arguments")
)

// Identity is who a certificate is issued to, as hardyd says.
type Identity struct {
	UserID      int64  `json:"userId"`
	Username    string `json:"username"`
	DisplayName string `json:"displayName"`
	Server      string `json:"server"`
}

var (
	usernameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`)
	serverRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)
	serialRE   = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// Validate checks the identity's format (hardyd's word is trusted for
// who it is; the format keeps junk out of certificates).
func (id Identity) Validate() error {
	if id.UserID <= 0 || !usernameRE.MatchString(id.Username) || !serverRE.MatchString(id.Server) {
		return fmt.Errorf("%w: user id, username or server name", ErrBadArgs)
	}
	if !utf8.ValidString(id.DisplayName) || len(id.DisplayName) > 128 || strings.ContainsAny(id.DisplayName, "\x00\r\n") {
		return fmt.Errorf("%w: display name", ErrBadArgs)
	}
	return nil
}

// CertInfo describes one issued certificate (never the key).
type CertInfo struct {
	Serial      string     `json:"serial"`
	UserID      int64      `json:"userId"`
	Username    string     `json:"username"`
	DisplayName string     `json:"displayName"`
	Server      string     `json:"server"`
	NotBefore   time.Time  `json:"notBefore"`
	NotAfter    time.Time  `json:"notAfter"`
	RevokedAt   *time.Time `json:"revokedAt,omitempty"`
	RevokedBy   string     `json:"revokedBy,omitempty"`
	// Superseded: a newer certificate replaced this one (renewal or a
	// changed name); it can't sign any more but isn't revoked.
	Superseded bool   `json:"superseded,omitempty"`
	CertPEM    string `json:"certPem"`
}

// Active reports whether the certificate can sign at t.
func (c CertInfo) Active(t time.Time) bool {
	return c.RevokedAt == nil && !c.Superseded && t.Before(c.NotAfter) && !t.Before(c.NotBefore)
}

// State is the authority's public state: the CA certificate and every
// certificate issued.
type State struct {
	CAPEM string     `json:"caPem"`
	Certs []CertInfo `json:"certs"`
}

// Authority keeps the CA and the people's keys in Dir (root's own folder,
// 0700). Every call is serialised.
type Authority struct {
	Dir string
	// KeyBits is the RSA key size (3072 when zero; tests use less).
	KeyBits int
	// Server names the CA ("HardlineOS document signing (<server>)").
	Server func() string
	Now    func() time.Time

	mu sync.Mutex
}

const (
	caKeyFile  = "ca.key"
	caCertFile = "ca.crt"
	stateFile  = "state.json"
)

func (a *Authority) now() time.Time {
	if a.Now != nil {
		return a.Now().UTC()
	}
	return time.Now().UTC()
}

func (a *Authority) bits() int {
	if a.KeyBits > 0 {
		return a.KeyBits
	}
	return 3072
}

func (a *Authority) path(name string) string { return filepath.Join(a.Dir, name) }

func keyFile(serial string) string { return "key-" + serial + ".pem" }

func (a *Authority) read(name string) ([]byte, error) {
	return rootfile.ReadFileInRootDir(a.path(name))
}

func (a *Authority) write(name string, b []byte) error {
	return rootfile.WriteInRootDir(a.path(name), b, 0o600, 0o700)
}

func newSerial() (*big.Int, string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, "", err
	}
	b[0] &= 0x7f // positive
	b[0] |= 0x10 // always 16 bytes, so always 32 hex digits
	return new(big.Int).SetBytes(b), hex.EncodeToString(b), nil
}

func encodeKey(k *rsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func decodeKey(b []byte) (*rsa.PrivateKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "PRIVATE KEY" {
		return nil, errors.New("not a PEM private key")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an RSA key")
	}
	return rk, nil
}

// ParseCertPEM parses one PEM certificate.
func ParseCertPEM(s string) (*x509.Certificate, error) {
	blk, _ := pem.Decode([]byte(s))
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, errors.New("not a PEM certificate")
	}
	return x509.ParseCertificate(blk.Bytes)
}

func certPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// ca loads the CA, making it on first use.
func (a *Authority) ca() (*x509.Certificate, *rsa.PrivateKey, error) {
	if err := rootfile.EnsureRootDir(a.Dir, 0o700); err != nil {
		return nil, nil, err
	}
	kb, kerr := a.read(caKeyFile)
	cb, cerr := a.read(caCertFile)
	if kerr == nil && cerr == nil {
		k, err := decodeKey(kb)
		if err != nil {
			return nil, nil, fmt.Errorf("CA key: %w", err)
		}
		c, err := ParseCertPEM(string(cb))
		if err != nil {
			return nil, nil, fmt.Errorf("CA certificate: %w", err)
		}
		if !c.PublicKey.(*rsa.PublicKey).Equal(&k.PublicKey) {
			return nil, nil, errors.New("the CA certificate doesn't match its key")
		}
		return c, k, nil
	}
	if !errors.Is(kerr, fs.ErrNotExist) || !errors.Is(cerr, fs.ErrNotExist) {
		// One without the other: never silently replace a CA.
		return nil, nil, fmt.Errorf("the document signing CA is incomplete (key: %v, certificate: %v)", kerr, cerr)
	}
	k, err := rsa.GenerateKey(rand.Reader, a.bits())
	if err != nil {
		return nil, nil, err
	}
	sn, _, err := newSerial()
	if err != nil {
		return nil, nil, err
	}
	server := "server"
	if a.Server != nil {
		if s := a.Server(); s != "" {
			server = s
		}
	}
	now := a.now()
	spki, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	ski := sha256.Sum256(spki)
	tmpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: "HardlineOS document signing (" + server + ")", Organization: []string{"HardlineOS"}, OrganizationalUnit: []string{server}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(CAValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		SubjectKeyId:          ski[:20],
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		return nil, nil, err
	}
	kp, err := encodeKey(k)
	if err != nil {
		return nil, nil, err
	}
	// Key first: a crash between the two leaves "incomplete", which is
	// reported, never a certificate without its key.
	if err := rootfile.CreateExclusive(a.path(caKeyFile), kp, 0o600, 0o700); err != nil {
		return nil, nil, err
	}
	if err := rootfile.CreateExclusive(a.path(caCertFile), []byte(certPEM(der)), 0o600, 0o700); err != nil {
		return nil, nil, err
	}
	c, err := x509.ParseCertificate(der)
	return c, k, err
}

func (a *Authority) load() (*State, error) {
	b, err := a.read(stateFile)
	if errors.Is(err, fs.ErrNotExist) {
		return &State{}, nil
	}
	if err != nil {
		return nil, err
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("document signing state: %w", err)
	}
	return &st, nil
}

func (a *Authority) save(st *State) error {
	b, err := json.MarshalIndent(st, "", " ")
	if err != nil {
		return err
	}
	return a.write(stateFile, b)
}

// current is the person's newest active certificate.
func current(st *State, uid int64, t time.Time) (int, bool) {
	for i := len(st.Certs) - 1; i >= 0; i-- {
		if st.Certs[i].UserID == uid && st.Certs[i].Active(t) {
			return i, true
		}
	}
	return -1, false
}

// List returns the CA certificate and every certificate issued (the CA is
// made if it doesn't exist yet).
func (a *Authority) List() (*State, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	c, _, err := a.ca()
	if err != nil {
		return nil, err
	}
	st, err := a.load()
	if err != nil {
		return nil, err
	}
	st.CAPEM = certPEM(c.Raw)
	return st, nil
}

// Cert returns the person's current certificate; with issue, one is made
// when there's none, it expires within RenewBefore, or the identity
// (username, display name, server) changed. The old one is superseded.
func (a *Authority) Cert(id Identity, issue bool) (CertInfo, string, bool, error) {
	if err := id.Validate(); err != nil {
		return CertInfo{}, "", false, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	caCert, caKey, err := a.ca()
	if err != nil {
		return CertInfo{}, "", false, err
	}
	st, err := a.load()
	if err != nil {
		return CertInfo{}, "", false, err
	}
	now := a.now()
	if i, ok := current(st, id.UserID, now); ok {
		c := st.Certs[i]
		same := c.Username == id.Username && c.DisplayName == id.DisplayName && c.Server == id.Server
		// After a settings restore the certificates are listed but people's
		// keys aren't there (backups keep only the CA): a new one is issued.
		_, kerr := os.Lstat(a.path(keyFile(c.Serial)))
		if !issue || (same && kerr == nil && c.NotAfter.Sub(now) > RenewBefore) {
			return c, certPEM(caCert.Raw), false, nil
		}
	}
	if !issue {
		return CertInfo{}, certPEM(caCert.Raw), false, ErrNoCert
	}
	if len(st.Certs) >= MaxCerts {
		return CertInfo{}, "", false, errors.New("too many signing certificates were issued on this server")
	}
	k, err := rsa.GenerateKey(rand.Reader, a.bits())
	if err != nil {
		return CertInfo{}, "", false, err
	}
	sn, serial, err := newSerial()
	if err != nil {
		return CertInfo{}, "", false, err
	}
	cn := id.Username
	if id.DisplayName != "" {
		cn = id.DisplayName
	}
	if len(cn) > 64 {
		cn = cn[:64]
		for !utf8.ValidString(cn) {
			cn = cn[:len(cn)-1]
		}
	}
	spki, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	ski := sha256.Sum256(spki)
	tmpl := &x509.Certificate{
		SerialNumber: sn,
		Subject: pkix.Name{
			CommonName:         cn,
			Organization:       []string{"HardlineOS"},
			OrganizationalUnit: []string{id.Server},
			ExtraNames:         []pkix.AttributeTypeAndValue{{Type: OIDUserID, Value: id.Username}},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(UserValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{OIDDocumentSigning, OIDAdobeAuthenticDocuments},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          ski[:20],
		AuthorityKeyId:        caCert.SubjectKeyId,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
	if err != nil {
		return CertInfo{}, "", false, err
	}
	kp, err := encodeKey(k)
	if err != nil {
		return CertInfo{}, "", false, err
	}
	if err := rootfile.CreateExclusive(a.path(keyFile(serial)), kp, 0o600, 0o700); err != nil {
		return CertInfo{}, "", false, err
	}
	// The person's older certificates stop signing (their keys go).
	for i := range st.Certs {
		if st.Certs[i].UserID == id.UserID && st.Certs[i].RevokedAt == nil && !st.Certs[i].Superseded {
			st.Certs[i].Superseded = true
			a.dropKey(st.Certs[i].Serial)
		}
	}
	info := CertInfo{Serial: serial, UserID: id.UserID, Username: id.Username, DisplayName: id.DisplayName, Server: id.Server,
		NotBefore: tmpl.NotBefore, NotAfter: tmpl.NotAfter, CertPEM: certPEM(der)}
	st.Certs = append(st.Certs, info)
	if err := a.save(st); err != nil {
		a.dropKey(serial)
		return CertInfo{}, "", false, err
	}
	return info, certPEM(caCert.Raw), true, nil
}

// dropKey removes a private key that may no longer sign. The folder is
// root's own 0700 one (EnsureRootDir checked it), and Remove never
// follows a link.
func (a *Authority) dropKey(serial string) {
	if serialRE.MatchString(serial) {
		_ = os.Remove(a.path(keyFile(serial)))
	}
}

// SignDigest signs a SHA-256 digest with the person's current key; serial
// must be that certificate's (so the signature matches the certificate
// hardyd put in the CMS structure).
func (a *Authority) SignDigest(uid int64, serial string, digest []byte) ([]byte, error) {
	if uid <= 0 || !serialRE.MatchString(serial) || len(digest) != sha256.Size {
		return nil, fmt.Errorf("%w: user, serial or digest", ErrBadArgs)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	st, err := a.load()
	if err != nil {
		return nil, err
	}
	var found *CertInfo
	for i := range st.Certs {
		if st.Certs[i].Serial == serial {
			found = &st.Certs[i]
		}
	}
	switch {
	case found == nil || found.UserID != uid:
		return nil, ErrMismatch
	case found.RevokedAt != nil:
		return nil, ErrRevoked
	case !found.Active(a.now()):
		return nil, ErrMismatch
	}
	kb, err := a.read(keyFile(serial))
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	k, err := decodeKey(kb)
	if err != nil {
		return nil, err
	}
	return k.Sign(rand.Reader, digest, crypto.SHA256)
}

// Revoke revokes every active certificate of the person and deletes their
// keys; the next signing issues a new one. It returns what was revoked.
func (a *Authority) Revoke(uid int64, by string) ([]CertInfo, error) {
	if uid <= 0 || len(by) > 128 {
		return nil, fmt.Errorf("%w: user", ErrBadArgs)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	st, err := a.load()
	if err != nil {
		return nil, err
	}
	now := a.now()
	var out []CertInfo
	for i := range st.Certs {
		c := &st.Certs[i]
		if c.UserID != uid || c.RevokedAt != nil || c.Superseded {
			continue
		}
		t := now
		c.RevokedAt, c.RevokedBy = &t, by
		out = append(out, *c)
	}
	if len(out) == 0 {
		return nil, ErrNoCert
	}
	if err := a.save(st); err != nil {
		return nil, err
	}
	for _, c := range out {
		a.dropKey(c.Serial)
	}
	return out, nil
}

// Summary lists people's newest certificate each, newest first (for the
// administrator's list).
func Summary(st *State) []CertInfo {
	newest := map[int64]CertInfo{}
	for _, c := range st.Certs {
		if o, ok := newest[c.UserID]; !ok || !c.NotBefore.Before(o.NotBefore) {
			newest[c.UserID] = c
		}
	}
	out := make([]CertInfo, 0, len(newest))
	for _, c := range newest {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out
}
