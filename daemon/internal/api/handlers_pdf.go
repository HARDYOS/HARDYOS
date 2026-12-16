package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/hardyos/hardyos/daemon/internal/audit"
	"github.com/hardyos/hardyos/daemon/internal/auth"
	"github.com/hardyos/hardyos/daemon/internal/docsign"
	"github.com/hardyos/hardyos/daemon/internal/files"
	"github.com/hardyos/hardyos/daemon/internal/fileworker"
	"github.com/hardyos/hardyos/daemon/internal/jobs"
	"github.com/hardyos/hardyos/daemon/internal/priv"
)

// PDF tools (docs/pdf-tools.md, decisions 595-599). Editing happens in
// the browser and saves through the files API; the server's part is
// signing (with hardyd-priv holding every key, decision 596),
// verification, the people's saved signatures and the administrators'
// certificate list. Signing and saved-signature changes are quick
// synchronous operations, audited, like passkey changes (decision 548).

// ReauthWindow is how long a re-authentication lets someone sign.
const ReauthWindow = 5 * time.Minute

// Saved signature limits.
const (
	maxSavedSignatures = 20
	maxSignatureName   = 60
)

func (s *Server) pdfRoutes() {
	m := s.mux
	m.Handle("POST /api/v1/pdf/reauth", s.authed(s.handlePDFReauth))
	m.Handle("GET /api/v1/pdf/signatures", s.authed(s.handlePDFSignatures))
	m.Handle("POST /api/v1/pdf/signatures", s.authed(s.handlePDFSignatureAdd))
	m.Handle("GET /api/v1/pdf/signatures/{id}/image", s.authed(s.handlePDFSignatureImage))
	m.Handle("DELETE /api/v1/pdf/signatures/{id}", s.authed(s.handlePDFSignatureDelete))
	m.Handle("POST /api/v1/pdf/sign", s.authed(s.handlePDFSign))
	m.Handle("GET /api/v1/pdf/verify", s.authed(s.handlePDFVerify))
	m.Handle("GET /api/v1/pdf/certificate", s.authed(s.handlePDFMyCertificate))
	m.Handle("GET /api/v1/pdf/certificates", s.admin(s.handlePDFCertificates))
	m.Handle("POST /api/v1/pdf/certificates/{id}/revoke", s.admin(s.handlePDFCertRevoke))
	m.Handle("POST /api/v1/pdf/certificates/{id}/reissue", s.admin(s.handlePDFCertReissue))
}

// ---- re-authentication ------------------------------------------------------

// pdfStepUps remembers, per desktop session (by a hash of its token), until
// when its person may sign. Memory only: a restart asks again.
type pdfStepUps struct {
	mu sync.Mutex
	m  map[[32]byte]pdfStepUp
}

type pdfStepUp struct {
	uid   int64
	until time.Time
}

func pdfSessionKey(tok string) [32]byte { return sha256.Sum256([]byte("pdf-reauth\x00" + tok)) }

func (p *pdfStepUps) grant(tok string, uid int64, until time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil {
		p.m = map[[32]byte]pdfStepUp{}
	}
	now := time.Now()
	for k, v := range p.m {
		if now.After(v.until) {
			delete(p.m, k)
		}
	}
	p.m[pdfSessionKey(tok)] = pdfStepUp{uid: uid, until: until}
}

// fresh reports whether this session's person re-authenticated within the
// window: the same session token and the same account.
func (p *pdfStepUps) fresh(tok string, uid int64) (time.Time, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	v, ok := p.m[pdfSessionKey(tok)]
	if !ok || v.uid != uid || time.Now().After(v.until) {
		return time.Time{}, false
	}
	return v.until, true
}

// PDFReauthRequest proves the person is at the keyboard: their password,
// or a current authenticator (or recovery) code when two-factor sign-in is
// on.
type PDFReauthRequest struct {
	Password string `json:"password,omitempty"`
	Code     string `json:"code,omitempty"`
}

// PDFReauthResponse says until when signing is allowed.
type PDFReauthResponse struct {
	Until time.Time `json:"until"`
}

func (s *Server) handlePDFReauth(w http.ResponseWriter, r *http.Request, u *auth.User) {
	var req PDFReauthRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	tok, ok := s.sessionToken(r)
	if !ok || tok == "" {
		writeError(w, http.StatusForbidden, "no_session", "signing needs a desktop sign-in")
		return
	}
	// From outside (the app gateway, a router, any address that isn't
	// home): the public sign-in buckets too, which slow guessing down.
	outside := s.notHome(r)
	pubKeys := []string{"pub-pdf-reauth-ip:" + s.clientIP(r), "pub-pdf-reauth:" + strconv.FormatInt(u.ID, 10)}
	if outside {
		for _, k := range pubKeys {
			if ok, wait := s.pubLimiter.Allowed(k); !ok {
				s.record(r, u, "pdf.reauth", u.Username, audit.Denied, "rate limited (outside)")
				writeError(w, http.StatusTooManyRequests, "rate_limited", fmt.Sprintf("too many tries; try again in %d seconds", int(wait.Seconds())+1))
				return
			}
		}
	}
	failed := func() {
		if outside {
			for _, k := range pubKeys {
				s.pubLimiter.Fail(k)
			}
		}
	}
	// With an authenticator app, a code is what proves presence: the
	// password alone isn't enough (decision 597, as amended).
	needCode := false
	if s.mfa != nil {
		on, err := s.mfa.Enabled(r.Context(), u.ID)
		if err != nil {
			internalError(s, w, err)
			return
		}
		needCode = on
	}
	switch {
	case req.Password != "" && req.Code != "":
		writeError(w, http.StatusBadRequest, "invalid", "give your password or a code, not both")
		return
	case req.Code != "":
		if s.mfa == nil {
			writeError(w, http.StatusBadRequest, "invalid", "two-factor sign-in isn't available; use your password")
			return
		}
		if _, err := s.mfa.Verify(r.Context(), u, req.Code, s.origin(r)); err != nil {
			failed()
			s.record(r, u, "pdf.reauth", u.Username, audit.Failure, "code: "+err.Error())
			s.writeCodeError(w, err)
			return
		}
	case needCode:
		writeError(w, http.StatusUnauthorized, "code_required", "you use two-factor sign-in: confirm with a code from your authenticator app (or a recovery code)")
		return
	case req.Password != "":
		if !s.reauth(w, r, u, req.Password, "pdf.reauth") {
			failed()
			return
		}
	default:
		writeError(w, http.StatusBadRequest, "invalid", "give your password or a code")
		return
	}
	if outside {
		for _, k := range pubKeys {
			s.pubLimiter.Succeed(k)
		}
	}
	until := time.Now().Add(ReauthWindow).UTC()
	s.pdfReauth.grant(tok, u.ID, until)
	s.record(r, u, "pdf.reauth", u.Username, audit.Success, "")
	writeJSON(w, http.StatusOK, PDFReauthResponse{Until: until})
}

// ---- saved signatures -----------------------------------------------------

// PDFSavedSignature describes one of the person's saved signatures.
type PDFSavedSignature struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Kind      string    `json:"kind"`
	Width     int       `json:"width"`
	Height    int       `json:"height"`
	CreatedAt time.Time `json:"createdAt"`
}

// PDFSavedSignatures lists them.
type PDFSavedSignatures struct {
	Signatures []PDFSavedSignature `json:"signatures"`
}

// PDFSignatureAddRequest saves a signature image (a PNG, base64).
type PDFSignatureAddRequest struct {
	Name  string `json:"name"`
	Kind  string `json:"kind"`
	Image string `json:"image"`
}

func (s *Server) pdfDB(w http.ResponseWriter) bool {
	if s.cfg.DB == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "saved signatures need the database")
		return false
	}
	return true
}

func (s *Server) handlePDFSignatures(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !s.pdfDB(w) {
		return
	}
	rows, err := s.cfg.DB.QueryContext(r.Context(),
		`SELECT id, name, kind, width, height, created_at FROM pdf_signatures WHERE user_id = ? ORDER BY id`, u.ID)
	if err != nil {
		internalError(s, w, err)
		return
	}
	defer rows.Close()
	out := PDFSavedSignatures{Signatures: []PDFSavedSignature{}}
	for rows.Next() {
		var p PDFSavedSignature
		var at string
		if err := rows.Scan(&p.ID, &p.Name, &p.Kind, &p.Width, &p.Height, &at); err != nil {
			internalError(s, w, err)
			return
		}
		p.CreatedAt, _ = time.Parse(time.RFC3339Nano, at)
		out.Signatures = append(out.Signatures, p)
	}
	if err := rows.Err(); err != nil {
		internalError(s, w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func decodeImage(s string) ([]byte, error) {
	s = strings.TrimPrefix(s, "data:image/png;base64,")
	if len(s) > base64.StdEncoding.EncodedLen(docsign.MaxSignatureImageBytes)+4 {
		return nil, docsign.ErrBadImage
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, docsign.ErrBadImage
	}
	return docsign.CleanSignatureImage(b)
}

func validSignatureName(n string) bool {
	return n != "" && utf8.ValidString(n) && utf8.RuneCountInString(n) <= maxSignatureName && !strings.ContainsFunc(n, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

func (s *Server) handlePDFSignatureAdd(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !s.pdfDB(w) {
		return
	}
	var req PDFSignatureAddRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if !validSignatureName(req.Name) {
		writeError(w, http.StatusBadRequest, "invalid", fmt.Sprintf("give the signature a name of up to %d characters", maxSignatureName))
		return
	}
	if req.Kind != "drawn" && req.Kind != "typed" && req.Kind != "image" {
		writeError(w, http.StatusBadRequest, "invalid", "kind is drawn, typed or image")
		return
	}
	img, err := decodeImage(req.Image)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	wd, ht := pngSize(img)
	ctx := r.Context()
	tx, err := s.cfg.DB.BeginTx(ctx, nil)
	if err != nil {
		internalError(s, w, err)
		return
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM pdf_signatures WHERE user_id = ?`, u.ID).Scan(&n); err != nil {
		internalError(s, w, err)
		return
	}
	if n >= maxSavedSignatures {
		writeError(w, http.StatusConflict, "too_many", fmt.Sprintf("you can keep up to %d signatures; remove one first", maxSavedSignatures))
		return
	}
	now := time.Now().UTC()
	res, err := tx.ExecContext(ctx, `INSERT INTO pdf_signatures (user_id, name, kind, png, width, height, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		u.ID, req.Name, req.Kind, img, wd, ht, now.Format(time.RFC3339Nano))
	if err != nil {
		internalError(s, w, err)
		return
	}
	if err := tx.Commit(); err != nil {
		internalError(s, w, err)
		return
	}
	id, _ := res.LastInsertId()
	s.record(r, u, "pdf.signature.save", strconv.FormatInt(id, 10), audit.Success, req.Kind)
	writeJSON(w, http.StatusCreated, PDFSavedSignature{ID: id, Name: req.Name, Kind: req.Kind, Width: wd, Height: ht, CreatedAt: now})
}

func pngSize(b []byte) (int, int) {
	// A cleaned PNG: IHDR is first, width and height at 16..24.
	if len(b) < 24 {
		return 0, 0
	}
	be := func(x []byte) int { return int(x[0])<<24 | int(x[1])<<16 | int(x[2])<<8 | int(x[3]) }
	return be(b[16:20]), be(b[20:24])
}

// savedSignature reads one of u's own saved signatures; anyone else's is
// "not found" (the id says nothing about whether it exists).
func (s *Server) savedSignature(ctx context.Context, u *auth.User, id int64) ([]byte, error) {
	var img []byte
	err := s.cfg.DB.QueryRowContext(ctx, `SELECT png FROM pdf_signatures WHERE id = ? AND user_id = ?`, id, u.ID).Scan(&img)
	return img, err
}

func (s *Server) handlePDFSignatureImage(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !s.pdfDB(w) {
		return
	}
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	img, err := s.savedSignature(r.Context(), u, id)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "not_found", "no such signature")
		return
	}
	if err != nil {
		internalError(s, w, err)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	_, _ = w.Write(img)
}

func (s *Server) handlePDFSignatureDelete(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !s.pdfDB(w) {
		return
	}
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	res, err := s.cfg.DB.ExecContext(r.Context(), `DELETE FROM pdf_signatures WHERE id = ? AND user_id = ?`, id, u.ID)
	if err != nil {
		internalError(s, w, err)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeError(w, http.StatusNotFound, "not_found", "no such signature")
		return
	}
	s.record(r, u, "pdf.signature.delete", strconv.FormatInt(id, 10), audit.Success, "")
	w.WriteHeader(http.StatusNoContent)
}

// ---- the CA (through hardyd-priv) -------------------------------------------

func (s *Server) docsignPriv(w http.ResponseWriter) bool {
	if s.cfg.Priv == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "document signing needs the root helper")
		return false
	}
	return true
}

func (s *Server) serverName() string {
	// The machine's own name: it doesn't change with Remote Access's
	// hostnames, so certificates don't either.
	h, _ := os.Hostname()
	if h == "" {
		h = "hardlineos"
	}
	return strings.ToLower(h)
}

func (s *Server) identity(u *auth.User) docsign.Identity {
	return docsign.Identity{UserID: u.ID, Username: u.Username, DisplayName: u.DisplayName, Server: s.serverName()}
}

// docsignState is the CA and the revoked serials, for verification. CA
// certificates a settings restore just added (or refused) are audited the
// first time the list is read after it.
func (s *Server) docsignState(ctx context.Context) (*docsign.State, error) {
	var st docsign.State
	if err := s.cfg.Priv.Call(ctx, priv.OpDocSignList, struct{}{}, &st); err != nil {
		return nil, err
	}
	// Each fingerprint once (a restored one wins over a refused one), in
	// the order hardyd-priv lists them.
	type pending struct {
		fp, entry string
		restored  bool
	}
	var todo []pending
	seen := map[string]bool{}
	add := func(entry string, restored bool) {
		f := docsign.PendingFingerprint(entry)
		if !docsign.IsFingerprint(f) {
			s.log.Warn("document signing: a pending restored CA entry isn't a fingerprint", "entry", entry)
			return
		}
		if !seen[f] {
			seen[f] = true
			todo = append(todo, pending{fp: f, entry: entry, restored: restored})
		}
	}
	for _, e := range st.RestoredCAs {
		add(e, true)
	}
	for _, e := range st.RejectedCAs {
		add(e, false)
	}
	// A chunk (docsign.MaxAck at most) is audited and then acknowledged, so
	// hardyd-priv forgets only what's in the audit log (it keeps the rest,
	// so a restart in between doesn't lose them). A failed ack stops there:
	// only that chunk can be audited again next time, never the ones after
	// it, nor anything twice in one pass.
	for len(todo) > 0 {
		chunk := todo[:min(len(todo), docsign.MaxAck)]
		fps := make([]string, 0, len(chunk))
		var aerr error
		for _, p := range chunk {
			if p.restored {
				aerr = s.auditSystemErr(ctx, "pdf.ca.restore", p.fp, audit.Success, "an earlier document signing CA from a restored backup: its signatures count as this server's (SHA-256 "+p.fp+")")
			} else {
				aerr = s.auditSystemErr(ctx, "pdf.ca.restore", p.fp, audit.Denied, "a CA certificate in a restored backup isn't a document signing CA and was ignored: "+p.entry)
			}
			if aerr != nil {
				break
			}
			fps = append(fps, p.fp)
		}
		if len(fps) == 0 {
			break // nothing audited: hardyd-priv keeps them all
		}
		// Only what's in the audit log is acknowledged; a failed write
		// stops here (the rest waits for the next read).
		if err := s.cfg.Priv.Call(ctx, priv.OpDocSignAck, priv.DocSignAckArgs{Fingerprints: fps}, nil); err != nil {
			s.log.Warn("acknowledging restored signing CAs", "err", err)
			break
		}
		if aerr != nil {
			break
		}
		todo = todo[len(chunk):]
	}
	return &st, nil
}

// auditSystem records something the server did on its own.
func (s *Server) auditSystem(ctx context.Context, action, target string, outcome audit.Outcome, detail string) {
	_ = s.auditSystemErr(ctx, action, target, outcome, detail)
}

// auditSystemErr is auditSystem that reports a failed write.
func (s *Server) auditSystemErr(ctx context.Context, action, target string, outcome audit.Outcome, detail string) error {
	if s.audit == nil {
		return errors.New("no audit log")
	}
	if err := s.audit.Record(ctx, audit.Entry{Action: action, Target: target, Outcome: outcome, Detail: detail, Actor: "system"}); err != nil {
		s.log.Error("audit write failed", "action", action, "err", err)
		return err
	}
	return nil
}

// ---- signing ------------------------------------------------------------------

// PDFSignRequest signs a PDF the person can read. The visible stamp
// (Placement with a saved signature or an image) and the cryptographic
// signature are made in one step, so the stamp is covered.
type PDFSignRequest struct {
	Share     string             `json:"share"`
	Path      string             `json:"path"`
	Placement *docsign.Placement `json:"placement,omitempty"`
	// SignatureID is one of the person's saved signatures; Image a PNG
	// (base64) for this signing only. One of them with a Placement.
	SignatureID int64  `json:"signatureId,omitempty"`
	Image       string `json:"image,omitempty"`
	Reason      string `json:"reason,omitempty"`
	Location    string `json:"location,omitempty"`
	// SaveAs is "new" (a new file beside the original, the default) or
	// "overwrite" (needs write access; the old one stays in snapshots).
	SaveAs string `json:"saveAs,omitempty"`
	// Name is the new file's name ("new" only; default "<name> (signed).pdf").
	Name string `json:"name,omitempty"`
}

// PDFSignResponse says where the signed file is.
type PDFSignResponse struct {
	Share    string       `json:"share"`
	Path     string       `json:"path"`
	Entry    *files.Entry `json:"entry,omitempty"`
	SHA256   string       `json:"sha256"`
	Serial   string       `json:"serial"`
	SignedAt time.Time    `json:"signedAt"`
}

// validPDFName checks a save-as name: one name (no folders), a .pdf.
func validPDFName(n string) bool {
	if fileworker.CleanName(n) != nil || n == "" || len(n) > 200 || strings.HasPrefix(n, ".") {
		return false
	}
	return strings.HasSuffix(strings.ToLower(n), ".pdf") && len(n) > 4
}

// signedName is "<base> (signed).pdf", then "(signed 2)" and on.
func signedName(base string, n int) string {
	stem := strings.TrimSuffix(base, path.Ext(base))
	if n <= 1 {
		return stem + " (signed).pdf"
	}
	return fmt.Sprintf("%s (signed %d).pdf", stem, n)
}

func clipText(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if utf8.RuneCountInString(s) > n {
		s = string([]rune(s)[:n])
	}
	return s
}

// readPDF reads a file the person can read, up to MaxPDFBytes.
func (s *Server) readPDF(ctx context.Context, who files.Who, share, p string) ([]byte, *files.Entry, error) {
	f, e, err := s.files().Open(ctx, who, share, p)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	if e != nil && (e.Dir || e.Size > docsign.MaxPDFBytes) {
		return nil, e, errTooLarge
	}
	b, err := io.ReadAll(io.LimitReader(f, docsign.MaxPDFBytes+1))
	if err != nil {
		return nil, e, err
	}
	if len(b) > docsign.MaxPDFBytes {
		return nil, e, errTooLarge
	}
	return b, e, nil
}

var errTooLarge = fmt.Errorf("PDFs up to %d MB can be signed or checked here", docsign.MaxPDFBytes>>20)

func (s *Server) handlePDFSign(w http.ResponseWriter, r *http.Request, u *auth.User) {
	who, ok := s.filesWho(w, u)
	if !ok || !s.docsignPriv(w) || !s.pdfDB(w) {
		return
	}
	var req PDFSignRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	target := req.Share + ":/" + strings.Trim(req.Path, "/")
	tok, _ := s.sessionToken(r)
	if _, fresh := s.pdfReauth.fresh(tok, u.ID); tok == "" || !fresh {
		s.record(r, u, "pdf.sign", target, audit.Denied, "no recent re-authentication")
		writeError(w, http.StatusUnauthorized, "reauth_required", "confirm it's you (password or code) before signing")
		return
	}
	if req.SaveAs == "" {
		req.SaveAs = "new"
	}
	if req.SaveAs != "new" && req.SaveAs != "overwrite" {
		writeError(w, http.StatusBadRequest, "invalid", `saveAs is "new" or "overwrite"`)
		return
	}
	if req.SaveAs == "overwrite" && req.Name != "" {
		writeError(w, http.StatusBadRequest, "invalid", "a name is only for saving as a new file")
		return
	}
	if req.Name != "" && !validPDFName(req.Name) {
		writeError(w, http.StatusBadRequest, "invalid", "the new file's name must be a single name ending in .pdf")
		return
	}
	if req.SignatureID != 0 && req.Image != "" {
		writeError(w, http.StatusBadRequest, "invalid", "use a saved signature or an image, not both")
		return
	}
	if req.Placement != nil && req.SignatureID == 0 && req.Image == "" {
		writeError(w, http.StatusBadRequest, "invalid", "choose a signature to place")
		return
	}
	ctx := r.Context()
	// The stamp's image: the person's own saved signature, or one sent now.
	var img []byte
	var err error
	if req.Placement != nil {
		if req.SignatureID != 0 {
			img, err = s.savedSignature(ctx, u, req.SignatureID)
			if errors.Is(err, sql.ErrNoRows) {
				s.record(r, u, "pdf.sign", target, audit.Denied, "saved signature "+strconv.FormatInt(req.SignatureID, 10)+" isn't theirs")
				writeError(w, http.StatusNotFound, "not_found", "no such signature")
				return
			}
			if err != nil {
				internalError(s, w, err)
				return
			}
		} else if img, err = decodeImage(req.Image); err != nil {
			writeError(w, http.StatusBadRequest, "invalid", err.Error())
			return
		}
	}

	// A worker slot first, then the file (decision 599).
	ctx, release, err := s.pdfWorker.Hold(ctx, u.ID)
	if err != nil {
		writeError(w, http.StatusTooManyRequests, "busy", err.Error())
		return
	}
	defer release()
	p := strings.Trim(req.Path, "/")
	in, entry, err := s.readPDF(ctx, who, req.Share, p)
	if errors.Is(err, errTooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "too_large", err.Error())
		return
	}
	if err != nil {
		s.writeFilesError(w, err)
		return
	}
	inHash := sha256.Sum256(in)
	dir, base := path.Split(p)
	out := p
	if req.SaveAs == "overwrite" {
		if entry == nil || !entry.Writable {
			s.record(r, u, "pdf.sign", target, audit.Denied, "overwrite without write access")
			writeError(w, http.StatusForbidden, "no_access", "you can't change this file; save the signed copy as a new file")
			return
		}
	} else if req.Name != "" {
		out = dir + req.Name
		if _, err := s.files().Stat(ctx, who, req.Share, out); err == nil {
			writeError(w, http.StatusConflict, "exists", req.Name+" is already there")
			return
		} else if !errors.Is(err, files.ErrNotFound) {
			s.writeFilesError(w, err)
			return
		}
	} else {
		found := false
		for n := 1; n <= 50 && !found; n++ {
			out = dir + signedName(base, n)
			if _, err := s.files().Stat(ctx, who, req.Share, out); errors.Is(err, files.ErrNotFound) {
				found = true
			} else if err != nil {
				s.writeFilesError(w, err)
				return
			}
		}
		if !found {
			writeError(w, http.StatusConflict, "exists", "there are too many signed copies here; name this one")
			return
		}
	}

	// The certificate (issued on first use), then the signing itself.
	var cr priv.DocSignCertResult
	if err := s.cfg.Priv.Call(ctx, priv.OpDocSignCert, priv.DocSignCertArgs{Identity: s.identity(u), Issue: true}, &cr); err != nil {
		s.record(r, u, "pdf.sign", target, audit.Failure, "certificate: "+err.Error())
		s.writePrivError(w, err)
		return
	}
	if cr.CACreated {
		s.record(r, u, "pdf.ca.create", s.serverName(), audit.Success, "made for the first signing")
	}
	if cr.Issued {
		s.record(r, u, "pdf.certificate.issue", u.Username, audit.Success, "serial "+cr.Cert.Serial)
	}
	cert, err := docsign.ParseCertPEM(cr.Cert.CertPEM)
	if err != nil {
		internalError(s, w, err)
		return
	}
	ca, err := docsign.ParseCertPEM(cr.CAPEM)
	if err != nil {
		internalError(s, w, err)
		return
	}
	now := time.Now().UTC()
	sreq := docsign.Request{
		PDF: in, Cert: cert, CA: ca, Time: now,
		Name: firstNonEmpty(u.DisplayName, u.Username), Reason: clipText(req.Reason, 200), Location: clipText(req.Location, 100),
		Contact: u.Username + " on " + s.serverName(),
		Signer: &docsign.RemoteSigner{Ctx: ctx, Pub: cert.PublicKey, Fn: func(ctx context.Context, digest []byte) ([]byte, error) {
			var res priv.DocSignSignResult
			err := s.cfg.Priv.Call(ctx, priv.OpDocSignSign, priv.DocSignSignArgs{UserID: u.ID, Username: u.Username, Serial: cr.Cert.Serial,
				Digest: digest, File: target, FileHash: hex.EncodeToString(inHash[:])}, &res)
			return res.Signature, err
		}},
	}
	if req.Placement != nil {
		pl := *req.Placement
		stamp, err := docsign.Stamp{Image: img, Name: sreq.Name, User: u.Username, Server: s.serverName(), Time: now, Aspect: pl.Width / max(pl.Height, 1)}.PNG()
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid", err.Error())
			return
		}
		sreq.Placement, sreq.StampPNG = &pl, stamp
	}
	// Parsed and signed in a worker process (decision 599): a crafted
	// file can only crash that; our own check runs there before the result
	// comes back.
	signed, err := s.pdfWorker.Sign(ctx, u.ID, sreq)
	if err != nil {
		var pe *priv.Error
		s.record(r, u, "pdf.sign", target, audit.Failure, err.Error())
		switch {
		case errors.As(err, &pe):
			s.writePrivError(w, err)
		case errors.Is(err, docsign.ErrBusy):
			writeError(w, http.StatusTooManyRequests, "busy", err.Error())
		case errors.Is(err, docsign.ErrNotPDF), errors.Is(err, docsign.ErrBadArgs):
			writeError(w, http.StatusUnprocessableEntity, "not_signable", err.Error())
		default:
			internalError(s, w, err)
		}
		return
	}
	outHash := sha256.Sum256(signed)
	if err := s.writeWhole(ctx, who, req.Share, out, signed, req.SaveAs == "overwrite"); err != nil {
		s.record(r, u, "pdf.sign", target, audit.Failure, "saving: "+err.Error())
		s.writeFilesError(w, err)
		return
	}
	s.record(r, u, "pdf.sign", target, audit.Success, fmt.Sprintf("to %s:/%s; sha256 before %x, after %x; certificate %s",
		req.Share, out, inHash, outHash, cr.Cert.Serial))
	resp := PDFSignResponse{Share: req.Share, Path: out, SHA256: hex.EncodeToString(outHash[:]), Serial: cr.Cert.Serial, SignedAt: now}
	if e, err := s.files().Stat(ctx, who, req.Share, out); err == nil {
		resp.Entry = e
	}
	writeJSON(w, http.StatusOK, resp)
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}

// writeWhole writes a file the way uploads do: into a temporary file in
// the same folder as the person, then renamed into place (over the old
// one with replace, which snapshots keep).
func (s *Server) writeWhole(ctx context.Context, who files.Who, share, p string, b []byte, replace bool) error {
	dir, _ := path.Split(p)
	tmp := dir + fileworker.UploadPrefix + newUploadID()
	fs := s.files()
	f, err := fs.Create(ctx, who, share, tmp, false)
	if err != nil {
		return err
	}
	_, werr := io.Copy(f, bytes.NewReader(b))
	cerr := f.Close()
	if werr == nil {
		werr = cerr
	}
	if werr == nil {
		if replace {
			werr = fs.Replace(ctx, who, share, tmp, p)
		} else {
			werr = fs.Rename(ctx, who, share, tmp, share, p)
		}
	}
	if werr != nil {
		dctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_, _ = fs.DeleteItem(dctx, who, share, tmp, true)
	}
	return werr
}

// ---- verification ---------------------------------------------------------------

// PDFVerifyResponse is what a PDF's signatures say, checked against this
// server's document signing CA.
type PDFVerifyResponse struct {
	docsign.Verification
	// Server is this server's name, for "signed by this server".
	Server string `json:"server"`
}

func (s *Server) handlePDFVerify(w http.ResponseWriter, r *http.Request, u *auth.User) {
	who, ok := s.filesWho(w, u)
	if !ok {
		return
	}
	// A worker slot first, then the file (decision 599).
	ctx, release, err := s.pdfWorker.Hold(r.Context(), u.ID)
	if err != nil {
		writeError(w, http.StatusTooManyRequests, "busy", err.Error())
		return
	}
	defer release()
	q := r.URL.Query()
	b, _, err := s.readPDF(ctx, who, q.Get("share"), strings.Trim(q.Get("path"), "/"))
	if errors.Is(err, errTooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "too_large", err.Error())
		return
	}
	if err != nil {
		s.writeFilesError(w, err)
		return
	}
	// This server's CAs (the current one and those from before a restore)
	// and revocations. Checking never makes the CA.
	st := &docsign.State{}
	if s.cfg.Priv != nil {
		if got, err := s.docsignState(ctx); err == nil {
			st = got
		} else {
			s.log.Warn("pdf verify: the document signing CA isn't available", "err", err)
		}
	}
	v, err := s.pdfWorker.Verify(ctx, u.ID, b, st.Roots(), st.Revoked())
	if err != nil {
		if errors.Is(err, docsign.ErrNotPDF) {
			writeError(w, http.StatusUnprocessableEntity, "not_pdf", "this file can't be read as a PDF")
			return
		}
		internalError(s, w, err)
		return
	}
	writeJSON(w, http.StatusOK, PDFVerifyResponse{Verification: *v, Server: s.serverName()})
}

// ---- certificates -----------------------------------------------------------------

// PDFCertificate describes a signing certificate (never its key).
type PDFCertificate struct {
	UserID      int64      `json:"userId"`
	Username    string     `json:"username"`
	DisplayName string     `json:"displayName"`
	Serial      string     `json:"serial"`
	NotBefore   time.Time  `json:"notBefore"`
	NotAfter    time.Time  `json:"notAfter"`
	RevokedAt   *time.Time `json:"revokedAt,omitempty"`
	RevokedBy   string     `json:"revokedBy,omitempty"`
	State       string     `json:"state"` // active, revoked, expired, replaced
}

// PDFCA describes the document signing CA.
type PDFCA struct {
	Subject     string    `json:"subject"`
	SHA256      string    `json:"sha256"`
	NotAfter    time.Time `json:"notAfter"`
	Certificate string    `json:"certificate"` // PEM, to trust it elsewhere
}

// PDFMyCertificate is the person's own certificate, if they have one.
type PDFMyCertificate struct {
	Certificate *PDFCertificate `json:"certificate,omitempty"`
	CA          *PDFCA          `json:"ca,omitempty"`
}

// PDFCertificates is the administrators' list.
type PDFCertificates struct {
	CA *PDFCA `json:"ca,omitempty"`
	// PreviousCAs: CA certificates from before a restore, whose signatures
	// still count as this server's (their keys were never kept).
	PreviousCAs  []PDFCA          `json:"previousCas"`
	Certificates []PDFCertificate `json:"certificates"`
}

func certView(c docsign.CertInfo) PDFCertificate {
	st := "active"
	switch {
	case c.RevokedAt != nil:
		st = "revoked"
	case c.Superseded:
		st = "replaced"
	case time.Now().After(c.NotAfter):
		st = "expired"
	}
	return PDFCertificate{UserID: c.UserID, Username: c.Username, DisplayName: c.DisplayName, Serial: c.Serial,
		NotBefore: c.NotBefore, NotAfter: c.NotAfter, RevokedAt: c.RevokedAt, RevokedBy: c.RevokedBy, State: st}
}

func caView(caPEM string) *PDFCA {
	c, err := docsign.ParseCertPEM(caPEM)
	if err != nil {
		return nil
	}
	sum := sha256.Sum256(c.Raw)
	return &PDFCA{Subject: c.Subject.CommonName, SHA256: hex.EncodeToString(sum[:]), NotAfter: c.NotAfter, Certificate: caPEM}
}

func (s *Server) handlePDFMyCertificate(w http.ResponseWriter, r *http.Request, u *auth.User) {
	if !s.docsignPriv(w) {
		return
	}
	var cr priv.DocSignCertResult
	err := s.cfg.Priv.Call(r.Context(), priv.OpDocSignCert, priv.DocSignCertArgs{Identity: s.identity(u)}, &cr)
	var pe *priv.Error
	if err != nil && !(errors.As(err, &pe) && pe.Code == priv.CodeForbidden) {
		s.writePrivError(w, err)
		return
	}
	out := PDFMyCertificate{}
	if err == nil {
		c := certView(cr.Cert)
		out.Certificate = &c
		out.CA = caView(cr.CAPEM)
	} else if st, err := s.docsignState(r.Context()); err == nil {
		out.CA = caView(st.CAPEM) // nil until the first signing makes it
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handlePDFCertificates(w http.ResponseWriter, r *http.Request, _ *auth.User) {
	if !s.docsignPriv(w) {
		return
	}
	st, err := s.docsignState(r.Context())
	if err != nil {
		s.writePrivError(w, err)
		return
	}
	out := PDFCertificates{CA: caView(st.CAPEM), PreviousCAs: []PDFCA{}, Certificates: []PDFCertificate{}}
	for _, p := range st.PreviousCAs {
		for _, c := range docsign.ParseCertsPEM(p) {
			if v := caView(certPEMOf(c)); v != nil {
				out.PreviousCAs = append(out.PreviousCAs, *v)
			}
		}
	}
	for _, c := range docsign.Summary(st) {
		out.Certificates = append(out.Certificates, certView(c))
	}
	writeJSON(w, http.StatusOK, out)
}

// PDFCertConfirm confirms a revocation or reissue with the username typed.
type PDFCertConfirm struct {
	Confirm string `json:"confirm"`
}

// Job kinds for certificate changes (CLAUDE.md: state changes go through
// jobs and the audit log).
const (
	JobKindPDFCertRevoke  = "pdf.certificate.revoke"
	JobKindPDFCertReissue = "pdf.certificate.reissue"
)

type pdfCertJob struct {
	UserID int64  `json:"userId,omitempty"`
	Serial string `json:"serial,omitempty"`
	// Serials: exactly these certificates (an account deleted or given to
	// someone else: captured when the job was submitted, so a certificate
	// the new owner gets meanwhile is never touched).
	Serials []string `json:"serials,omitempty"`
	// IssuedBefore: with UserID, only certificates issued up to then.
	IssuedBefore *time.Time        `json:"issuedBefore,omitempty"`
	Identity     *docsign.Identity `json:"identity,omitempty"`
	By           string            `json:"by"`
	// Quiet: nothing to revoke is fine (an account deleted or replaced).
	Quiet bool `json:"quiet,omitempty"`
}

// PDFCertJobResult is what the jobs leave.
type PDFCertJobResult struct {
	Revoked []PDFCertificate `json:"revoked"`
	Issued  *PDFCertificate  `json:"issued,omitempty"`
}

func (s *Server) registerDocSignJobs(m *jobs.Manager) {
	pc := s.cfg.Priv
	revoke := func(jc *jobs.Context, p pdfCertJob) ([]PDFCertificate, error) {
		out := []PDFCertificate{}
		call := func(args priv.DocSignRevokeArgs) error {
			var res priv.DocSignRevokeResult
			err := pc.Call(jc, priv.OpDocSignRevoke, args, &res)
			var pe *priv.Error
			if err != nil && !(errors.As(err, &pe) && pe.Code == priv.CodeForbidden && (p.Quiet || p.Identity != nil)) {
				return err
			}
			for _, c := range res.Revoked {
				out = append(out, certView(c))
			}
			return nil
		}
		if p.Serials != nil {
			for _, sn := range p.Serials {
				if err := call(priv.DocSignRevokeArgs{Serial: sn, By: p.By}); err != nil {
					return nil, err
				}
			}
			return out, nil
		}
		return out, call(priv.DocSignRevokeArgs{UserID: p.UserID, Serial: p.Serial, By: p.By, IssuedBefore: p.IssuedBefore})
	}
	m.Register(jobs.Kind{Name: JobKindPDFCertRevoke, AdminOnly: true, Run: func(jc *jobs.Context) (any, error) {
		if pc == nil {
			return nil, priv.Errorf(priv.CodeUnavailable, "no root helper configured")
		}
		var p pdfCertJob
		if err := jc.Params(&p); err != nil {
			return nil, err
		}
		jc.Progress(20, "Revoking the signing certificate")
		out, err := revoke(jc, p)
		if err != nil {
			return nil, err
		}
		jc.Progress(100, "Done")
		return PDFCertJobResult{Revoked: out}, nil
	}})
	m.Register(jobs.Kind{Name: JobKindPDFCertReissue, AdminOnly: true, Run: func(jc *jobs.Context) (any, error) {
		if pc == nil {
			return nil, priv.Errorf(priv.CodeUnavailable, "no root helper configured")
		}
		var p pdfCertJob
		if err := jc.Params(&p); err != nil || p.Identity == nil {
			return nil, errors.New("bad parameters")
		}
		jc.Progress(20, "Revoking the current certificate")
		p.UserID = p.Identity.UserID
		out, err := revoke(jc, p)
		if err != nil {
			return nil, err
		}
		jc.Progress(60, "Issuing a new certificate")
		var cr priv.DocSignCertResult
		if err := pc.Call(jc, priv.OpDocSignCert, priv.DocSignCertArgs{Identity: *p.Identity, Issue: true}, &cr); err != nil {
			return nil, err
		}
		if cr.CACreated {
			s.auditSystem(jc, "pdf.ca.create", s.serverName(), audit.Success, "made to reissue "+p.Identity.Username+"'s certificate, by "+p.By)
		}
		s.auditSystem(jc, "pdf.certificate.issue", p.Identity.Username, audit.Success, "serial "+cr.Cert.Serial+", reissued by "+p.By)
		c := certView(cr.Cert)
		jc.Progress(100, "Done")
		return PDFCertJobResult{Revoked: out, Issued: &c}, nil
	}})
}

func certPEMOf(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

// certTarget finds the account a certificate action is for and checks the
// typed confirmation. The account may be gone: then its certificates (by
// the id) still are, and the confirmation is their username.
func (s *Server) certTarget(w http.ResponseWriter, r *http.Request, admin *auth.User, action string) (int64, string, *auth.User, bool) {
	if !s.docsignPriv(w) || !s.jobsReady(w) {
		return 0, "", nil, false
	}
	id, ok := pathID(w, r)
	if !ok {
		return 0, "", nil, false
	}
	var req PDFCertConfirm
	if !decodeJSON(w, r, &req) {
		return 0, "", nil, false
	}
	username := ""
	u, err := s.users.Get(r.Context(), id)
	if err == nil {
		username = u.Username
	} else {
		u = nil
		if st, err := s.docsignState(r.Context()); err == nil {
			for _, c := range st.Certs {
				if c.UserID == id {
					username = c.Username
				}
			}
		}
	}
	if username == "" {
		s.record(r, admin, action, strconv.FormatInt(id, 10), audit.Failure, "no such account or certificate")
		writeError(w, http.StatusNotFound, "not_found", "no such account or certificate")
		return 0, "", nil, false
	}
	if !strings.EqualFold(strings.TrimSpace(req.Confirm), username) {
		s.record(r, admin, action, username, audit.Denied, "confirmation didn't match")
		writeError(w, http.StatusBadRequest, "confirm_required", "type the username to confirm")
		return 0, "", nil, false
	}
	return id, username, u, true
}

func (s *Server) handlePDFCertRevoke(w http.ResponseWriter, r *http.Request, admin *auth.User) {
	id, username, _, ok := s.certTarget(w, r, admin, "pdf.certificate.revoke")
	if !ok {
		return
	}
	st, err := s.docsignState(r.Context())
	if err != nil {
		s.writePrivError(w, err)
		return
	}
	active := false
	for _, c := range st.Certs {
		if c.UserID == id && c.RevokedAt == nil && !c.Superseded {
			active = true
		}
	}
	if !active {
		s.record(r, admin, "pdf.certificate.revoke", username, audit.Failure, "no active signing certificate")
		writeError(w, http.StatusNotFound, "not_found", username+" has no active signing certificate")
		return
	}
	s.submit(w, r, admin, JobKindPDFCertRevoke, "Revoke "+username+"'s signing certificate", pdfCertJob{UserID: id, By: admin.Username},
		"pdf.certificate.revoke", username, nil)
}

func (s *Server) handlePDFCertReissue(w http.ResponseWriter, r *http.Request, admin *auth.User) {
	_, username, u, ok := s.certTarget(w, r, admin, "pdf.certificate.reissue")
	if !ok {
		return
	}
	if u == nil {
		s.record(r, admin, "pdf.certificate.reissue", username, audit.Failure, "the account is gone")
		writeError(w, http.StatusConflict, "no_account", "the account is gone: its certificate can be revoked, not reissued")
		return
	}
	id := s.identity(u)
	s.submit(w, r, admin, JobKindPDFCertReissue, "Issue "+username+" a new signing certificate", pdfCertJob{Identity: &id, By: admin.Username},
		"pdf.certificate.reissue", username, nil)
}

// pdfAccountGone revokes a person's signing certificates when their
// account is deleted or given to someone else (as a job, audited).
func (s *Server) pdfAccountGone(ctx context.Context, uid int64, username, why string) {
	if s.cfg.Jobs == nil || s.cfg.Priv == nil {
		return
	}
	// The certificates are named now, by serial: the job never touches
	// one the account's next owner gets in the meantime. If they can't be
	// listed, the job revokes what was issued up to now instead.
	now := time.Now().UTC()
	params := pdfCertJob{By: why, Quiet: true}
	serials := []string{}
	st, err := s.docsignState(ctx)
	if err != nil {
		s.log.Warn("revoking signing certificates: listing them; revoking by issue time instead", "user", username, "err", err)
		params.UserID, params.IssuedBefore = uid, &now
	} else {
		for _, c := range st.Certs {
			if c.UserID == uid && c.RevokedAt == nil {
				serials = append(serials, c.Serial)
			}
		}
		if len(serials) == 0 {
			return
		}
		params.Serials = serials
	}
	j, err := s.cfg.Jobs.Submit(ctx, JobKindPDFCertRevoke, "Revoke "+username+"'s signing certificate", params, nil)
	detail := why + "; serials " + strings.Join(serials, ", ")
	if params.IssuedBefore != nil {
		detail = why + "; every certificate issued up to " + now.Format(time.RFC3339)
	}
	if err != nil {
		detail += "; couldn't start: " + err.Error()
		s.log.Error("revoking signing certificates", "user", username, "err", err)
	} else {
		detail += "; job " + j.ID
	}
	s.auditSystem(ctx, "pdf.certificate.revoke", username, audit.Success, detail)
}
