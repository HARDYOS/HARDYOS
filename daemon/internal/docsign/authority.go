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
	"bytes"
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
	"log/slog"
	"math/big"
	"net"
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

// State is the authority's public state: the CA certificate, the CA
// certificates this server had before (restored from a backup: their keys
// were never kept anywhere), and every certificate issued.
type State struct {
	CAPEM       string     `json:"caPem"`
	PreviousCAs []string   `json:"previousCas,omitempty"`
	Certs       []CertInfo `json:"certs"`
	// RestoredCAs and RejectedCAs: SHA-256 fingerprints of CA certificates
	// a restore added, or refused (not the signing CA profile), kept in the
	// state until hardyd has audited them (Ack), so a restart can't lose
	// them. Journalled when the merge happens.
	RestoredCAs []string `json:"restoredCas,omitempty"`
	RejectedCAs []string `json:"rejectedCas,omitempty"`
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
	// Log is the journal (hardyd-priv's): restored CA certificates are
	// written there when they're merged.
	Log *slog.Logger
}

func (a *Authority) log() *slog.Logger {
	if a.Log != nil {
		return a.Log
	}
	return slog.Default()
}

// Files in Dir. Backups take ca.crt, previous-cas.pem and state.json (never
// a key) and restore them into RestoredDir, which the authority merges on
// its next use (MergeRestored).
const (
	caKeyFile       = "ca.key"
	caCertFile      = "ca.crt"
	previousCAsFile = "previous-cas.pem"
	stateFile       = "state.json"
	// RestoredDir is where a settings restore puts the backed-up files.
	RestoredDir = "restored"
)

// BackupFiles are the files of Dir a backup keeps (public data only).
var BackupFiles = []string{caCertFile, previousCAsFile, stateFile}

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

// ParseCertsPEM parses every certificate in a PEM bundle (others skipped).
func ParseCertsPEM(s string) []*x509.Certificate {
	var out []*x509.Certificate
	rest := []byte(s)
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			return out
		}
		if blk.Type == "CERTIFICATE" {
			if c, err := x509.ParseCertificate(blk.Bytes); err == nil && c.IsCA {
				out = append(out, c)
			}
		}
	}
}

// Roots are the certificates a signature of this server chains to: the
// current CA and the ones from before a restore.
func (st *State) Roots() []*x509.Certificate {
	var out []*x509.Certificate
	if c, err := ParseCertPEM(st.CAPEM); err == nil {
		out = append(out, c)
	}
	for _, p := range st.PreviousCAs {
		out = append(out, ParseCertsPEM(p)...)
	}
	return out
}

// Revoked maps revoked serials to when.
func (st *State) Revoked() map[string]time.Time {
	out := map[string]time.Time{}
	for _, c := range st.Certs {
		if c.RevokedAt != nil {
			out[c.Serial] = *c.RevokedAt
		}
	}
	return out
}

func certPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// loadCA reads the CA; (nil, nil, nil) when there's none yet.
func (a *Authority) loadCA() (*x509.Certificate, *rsa.PrivateKey, error) {
	if err := rootfile.EnsureRootDir(a.Dir, 0o700); err != nil {
		return nil, nil, err
	}
	kb, kerr := a.read(caKeyFile)
	cb, cerr := a.read(caCertFile)
	switch {
	case kerr == nil && cerr == nil:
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
	case errors.Is(kerr, fs.ErrNotExist) && errors.Is(cerr, fs.ErrNotExist):
		return nil, nil, nil
	}
	// One without the other: never silently replace a CA.
	return nil, nil, fmt.Errorf("the document signing CA is incomplete (key: %v, certificate: %v)", kerr, cerr)
}

// ca loads the CA, making it when there's none (first signing or an
// administrator's reissue); created says it was just made.
func (a *Authority) ca() (*x509.Certificate, *rsa.PrivateKey, bool, error) {
	c, k, err := a.loadCA()
	if err != nil || c != nil {
		return c, k, false, err
	}
	k, err = rsa.GenerateKey(rand.Reader, a.bits())
	if err != nil {
		return nil, nil, false, err
	}
	sn, _, err := newSerial()
	if err != nil {
		return nil, nil, false, err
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
	_, everyV4, _ := net.ParseCIDR("0.0.0.0/0")
	_, everyV6, _ := net.ParseCIDR("::/0")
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
		// Only for documents: it can't vouch for web servers or e-mail.
		// E-mail protection too: NSS (poppler's pdfsig, Evince, Okular)
		// accepts a document signer only with it in the CA's and the
		// person's certificate. The name constraints still exclude every
		// e-mail address, so the CA can't vouch for anyone's mail.
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
		UnknownExtKeyUsage:          []asn1.ObjectIdentifier{OIDDocumentSigning, OIDAdobeAuthenticDocuments},
		PermittedDNSDomainsCritical: true,
		ExcludedDNSDomains:          []string{""},
		ExcludedIPRanges:            []*net.IPNet{everyV4, everyV6},
		ExcludedEmailAddresses:      []string{""},
		ExcludedURIDomains:          []string{""},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		return nil, nil, false, err
	}
	kp, err := encodeKey(k)
	if err != nil {
		return nil, nil, false, err
	}
	// Key first: a crash between the two leaves "incomplete", which is
	// reported, never a certificate without its key. Each file is written
	// whole and linked into place (rootfile.CreateExclusive).
	if err := rootfile.CreateExclusive(a.path(caKeyFile), kp, 0o600, 0o700); err != nil {
		return nil, nil, false, err
	}
	if err := rootfile.CreateExclusive(a.path(caCertFile), []byte(certPEM(der)), 0o600, 0o700); err != nil {
		return nil, nil, false, err
	}
	c, err = x509.ParseCertificate(der)
	return c, k, true, err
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
	st.CAPEM = ""
	if pb, err := a.read(previousCAsFile); err == nil {
		// Every earlier CA passes the profile check each time it's read,
		// including ones merged before the check existed.
		var keep bytes.Buffer
		for _, c := range ParseCertsPEM(string(pb)) {
			if IsSigningCAProfile(c) == nil {
				keep.WriteString(certPEM(c.Raw))
			}
		}
		if keep.Len() > 0 {
			st.PreviousCAs = []string{keep.String()}
		}
	}
	return &st, nil
}

func (a *Authority) save(st *State) error {
	out := *st
	out.CAPEM, out.PreviousCAs = "", nil
	b, err := json.MarshalIndent(&out, "", " ")
	if err != nil {
		return err
	}
	return a.write(stateFile, b)
}

// mergeRestored folds a settings restore's files (RestoredDir) into the
// authority: the restored CA certificates join the previous CAs (their
// signatures stay this server's), the restored certificates join the list
// with revocations merged (the earliest wins, so a restore never undoes a
// revocation), and certificates whose keys aren't here can't sign. The
// current CA, if any, is kept; a key never comes from a backup.
func (a *Authority) mergeRestored() error {
	rdir := filepath.Join(a.Dir, RestoredDir)
	if _, err := os.Lstat(rdir); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err := rootfile.EnsureRootDir(a.Dir, 0o700); err != nil {
		return err
	}
	read := func(name string) []byte {
		b, err := rootfile.ReadFileInRootDir(filepath.Join(rdir, name))
		if err != nil {
			return nil
		}
		return b
	}
	st, err := a.load()
	if err != nil {
		return err
	}
	var current *x509.Certificate
	if cb, err := a.read(caCertFile); err == nil {
		current, _ = ParseCertPEM(string(cb))
	}
	have := map[string]bool{}
	var prev []*x509.Certificate
	for _, p := range st.PreviousCAs {
		prev = append(prev, ParseCertsPEM(p)...)
	}
	prev = append(prev, ParseCertsPEM(string(read(caCertFile)))...)
	prev = append(prev, ParseCertsPEM(string(read(previousCAsFile)))...)
	var bundle bytes.Buffer
	known := map[string]bool{}
	for _, p := range st.PreviousCAs {
		for _, c := range ParseCertsPEM(p) {
			known[string(c.Raw)] = true
		}
	}
	for _, c := range prev {
		k := string(c.Raw)
		if have[k] || (current != nil && bytes.Equal(current.Raw, c.Raw)) {
			continue
		}
		// Only a document signing CA of HardlineOS's own profile: a
		// crafted backup can't add a CA that vouches for anything else.
		if err := IsSigningCAProfile(c); err != nil {
			fp := Fingerprint(c)
			a.log().Warn("AUDIT document signing: CA certificate in a restored backup refused", "sha256", fp, "reason", err.Error())
			var ok bool
			if st.RejectedCAs, ok = addPending(st.RejectedCAs, fp+" ("+err.Error()+")"); !ok {
				a.log().Warn("AUDIT document signing: too many refused CA certificates waiting to be audited; this one is only in the journal", "sha256", fp)
			}
			continue
		}
		have[k] = true
		bundle.WriteString(certPEM(c.Raw))
		if !known[k] {
			fp := Fingerprint(c)
			a.log().Warn("AUDIT document signing: earlier CA certificate restored from a backup", "sha256", fp, "subject", c.Subject.CommonName)
			var ok bool
			if st.RestoredCAs, ok = addPending(st.RestoredCAs, fp); !ok {
				a.log().Warn("AUDIT document signing: too many restored CA certificates waiting to be audited; this one is only in the journal", "sha256", fp)
			}
		}
	}
	var restored State
	if b := read(stateFile); b != nil {
		_ = json.Unmarshal(b, &restored)
	}
	idx := map[string]int{}
	for i, c := range st.Certs {
		idx[c.Serial] = i
	}
	for _, c := range restored.Certs {
		if !serialRE.MatchString(c.Serial) {
			continue
		}
		if i, ok := idx[c.Serial]; ok {
			cur := &st.Certs[i]
			if c.RevokedAt != nil && (cur.RevokedAt == nil || c.RevokedAt.Before(*cur.RevokedAt)) {
				cur.RevokedAt, cur.RevokedBy = c.RevokedAt, c.RevokedBy
			}
			continue
		}
		if len(st.Certs) >= MaxCerts {
			break
		}
		if _, err := os.Lstat(a.path(keyFile(c.Serial))); err != nil {
			c.Superseded = true
		}
		idx[c.Serial] = len(st.Certs)
		st.Certs = append(st.Certs, c)
	}
	sort.SliceStable(st.Certs, func(i, j int) bool { return st.Certs[i].NotBefore.Before(st.Certs[j].NotBefore) })
	if bundle.Len() > 0 {
		if err := a.write(previousCAsFile, bundle.Bytes()); err != nil {
			return err
		}
	}
	if err := a.save(st); err != nil {
		return err
	}
	for _, n := range BackupFiles {
		_ = os.Remove(filepath.Join(rdir, n))
	}
	return os.Remove(rdir)
}

// prepare merges a pending restore; every public call starts with it.
func (a *Authority) prepare() (*State, error) {
	if err := a.mergeRestored(); err != nil {
		return nil, fmt.Errorf("merging the restored document signing files: %w", err)
	}
	return a.load()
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

// List returns the CA certificates and every certificate issued. It never
// makes the CA (CAPEM is "" until someone signs).
func (a *Authority) List() (*State, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	st, err := a.prepare()
	if err != nil {
		return nil, err
	}
	c, _, err := a.loadCA()
	if err != nil {
		return nil, err
	}
	if c != nil {
		st.CAPEM = certPEM(c.Raw)
	}
	return st, nil
}

// MaxAck is how many fingerprints one Ack takes; MaxPendingCAs how many
// restored and how many refused CA certificates wait for hardyd's audit
// (more are only in the journal).
const (
	MaxAck        = 100
	MaxPendingCAs = 100
)

var fingerprintRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// IsFingerprint reports a SHA-256 fingerprint as Fingerprint writes it.
func IsFingerprint(s string) bool { return fingerprintRE.MatchString(s) }

// PendingFingerprint is the fingerprint of a RestoredCAs or RejectedCAs
// entry (a refused one carries its reason after it).
func PendingFingerprint(entry string) string {
	fp, _, _ := strings.Cut(entry, " ")
	return fp
}

// addPending adds entry to l unless its fingerprint is there already or l
// is full; false when it wasn't added.
func addPending(l []string, entry string) ([]string, bool) {
	fp := PendingFingerprint(entry)
	for _, x := range l {
		if PendingFingerprint(x) == fp {
			return l, true
		}
	}
	if len(l) >= MaxPendingCAs {
		return l, false
	}
	return append(l, entry), true
}

// Ack drops restored and refused CA fingerprints hardyd has audited (at
// most MaxAck, each a SHA-256 fingerprint).
func (a *Authority) Ack(fps []string) error {
	if len(fps) > MaxAck {
		return fmt.Errorf("%w: at most %d fingerprints", ErrBadArgs, MaxAck)
	}
	done := map[string]bool{}
	for _, f := range fps {
		if !IsFingerprint(f) {
			return fmt.Errorf("%w: fingerprint", ErrBadArgs)
		}
		done[f] = true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	st, err := a.prepare()
	if err != nil {
		return err
	}
	keep := func(l []string) []string {
		var out []string
		for _, x := range l {
			if !done[PendingFingerprint(x)] {
				out = append(out, x)
			}
		}
		return out
	}
	st.RestoredCAs, st.RejectedCAs = keep(st.RestoredCAs), keep(st.RejectedCAs)
	return a.save(st)
}

// Fingerprint is a certificate's SHA-256, hex.
func Fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

// IsSigningCAProfile checks a CA certificate has the profile of a
// HardlineOS document signing CA: self-signed, a CA for one level, key
// usage certificate signing, the document signing usage, and critical
// name constraints that exclude every DNS name, IP range, e-mail address
// and URI.
func IsSigningCAProfile(c *x509.Certificate) error {
	switch {
	case !c.IsCA || !c.BasicConstraintsValid:
		return errors.New("not a CA")
	case !bytes.Equal(c.RawIssuer, c.RawSubject) || c.CheckSignatureFrom(c) != nil:
		return errors.New("not self-signed")
	case c.KeyUsage&x509.KeyUsageCertSign == 0:
		return errors.New("no certificate signing usage")
	case !hasOID(c.UnknownExtKeyUsage, OIDDocumentSigning):
		return errors.New("not for document signing")
	case c.MaxPathLen != 0 || !c.MaxPathLenZero:
		return errors.New("path length isn't zero")
	case !c.PermittedDNSDomainsCritical || !excludesAll(c):
		return errors.New("doesn't exclude every name")
	}
	return nil
}

func hasOID(list []asn1.ObjectIdentifier, oid asn1.ObjectIdentifier) bool {
	for _, o := range list {
		if o.Equal(oid) {
			return true
		}
	}
	return false
}

func excludesAll(c *x509.Certificate) bool {
	has := func(l []string) bool {
		for _, x := range l {
			if x == "" {
				return true
			}
		}
		return false
	}
	v4, v6 := false, false
	for _, n := range c.ExcludedIPRanges {
		if ones, bits := n.Mask.Size(); ones == 0 {
			v4 = v4 || bits == 32
			v6 = v6 || bits == 128
		}
	}
	return has(c.ExcludedDNSDomains) && has(c.ExcludedEmailAddresses) && has(c.ExcludedURIDomains) && v4 && v6
}

// CertResult is what Cert answers.
type CertResult struct {
	Cert      CertInfo
	CAPEM     string
	Issued    bool
	CACreated bool
}

// Cert returns the person's current certificate; with issue, one is made
// when there's none, it expires within RenewBefore, its key is missing
// (after a restore) or the identity (username, display name, server)
// changed; the old one is superseded. Without issue nothing is created,
// not even the CA.
func (a *Authority) Cert(id Identity, issue bool) (CertResult, error) {
	if err := id.Validate(); err != nil {
		return CertResult{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	st, err := a.prepare()
	if err != nil {
		return CertResult{}, err
	}
	var res CertResult
	var caCert *x509.Certificate
	var caKey *rsa.PrivateKey
	if issue {
		caCert, caKey, res.CACreated, err = a.ca()
	} else {
		caCert, caKey, err = a.loadCA()
	}
	if err != nil {
		return CertResult{}, err
	}
	if caCert != nil {
		res.CAPEM = certPEM(caCert.Raw)
	}
	now := a.now()
	if i, ok := current(st, id.UserID, now); ok {
		c := st.Certs[i]
		same := c.Username == id.Username && c.DisplayName == id.DisplayName && c.Server == id.Server
		_, kerr := os.Lstat(a.path(keyFile(c.Serial)))
		if !issue || (same && kerr == nil && c.NotAfter.Sub(now) > RenewBefore) {
			res.Cert = c
			return res, nil
		}
	}
	if !issue || caKey == nil {
		return res, ErrNoCert
	}
	if len(st.Certs) >= MaxCerts {
		return CertResult{}, errors.New("too many signing certificates were issued on this server")
	}
	k, err := rsa.GenerateKey(rand.Reader, a.bits())
	if err != nil {
		return CertResult{}, err
	}
	sn, serial, err := newSerial()
	if err != nil {
		return CertResult{}, err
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
		return CertResult{}, err
	}
	kp, err := encodeKey(k)
	if err != nil {
		return CertResult{}, err
	}
	if err := rootfile.CreateExclusive(a.path(keyFile(serial)), kp, 0o600, 0o700); err != nil {
		return CertResult{}, err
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
		return CertResult{}, err
	}
	res.Cert, res.Issued = info, true
	return res, nil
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
	st, err := a.prepare()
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

// Revoke revokes the person's active certificates (uid > 0), or the one
// with serial, and deletes their keys; the next signing issues a new one.
// It returns what was revoked.
func (a *Authority) Revoke(uid int64, serial, by string) ([]CertInfo, error) {
	return a.revoke(uid, serial, by, time.Time{})
}

// RevokeIssuedBefore revokes the person's certificates issued at or before
// cutoff, never one issued after it (an account's next owner's).
func (a *Authority) RevokeIssuedBefore(uid int64, by string, cutoff time.Time) ([]CertInfo, error) {
	if cutoff.IsZero() {
		return nil, fmt.Errorf("%w: cutoff", ErrBadArgs)
	}
	return a.revoke(uid, "", by, cutoff)
}

// issuedAt is when a certificate was made (its NotBefore is set 5
// minutes earlier).
func issuedAt(c CertInfo) time.Time { return c.NotBefore.Add(5 * time.Minute) }

func (a *Authority) revoke(uid int64, serial, by string, cutoff time.Time) ([]CertInfo, error) {
	if (uid <= 0 && serial == "") || (serial != "" && !serialRE.MatchString(serial)) || len(by) > 128 {
		return nil, fmt.Errorf("%w: user or serial", ErrBadArgs)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	st, err := a.prepare()
	if err != nil {
		return nil, err
	}
	now := a.now()
	var out []CertInfo
	for i := range st.Certs {
		c := &st.Certs[i]
		if c.RevokedAt != nil || (serial != "" && c.Serial != serial) || (uid > 0 && c.UserID != uid) {
			continue
		}
		if !cutoff.IsZero() && issuedAt(*c).After(cutoff) {
			continue
		}
		// Revoking a person's certificates (by account) skips superseded
		// ones, which can't sign any more anyway; with a cutoff (an account
		// deleted or given to someone else) every certificate issued up to
		// it is revoked, superseded or not, so none of its signatures
		// still counts as that account's.
		if serial == "" && cutoff.IsZero() && c.Superseded {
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
