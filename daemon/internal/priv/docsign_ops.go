package priv

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/hardyos/hardyos/daemon/internal/docsign"
)

// Document signing (decision 596): the per-server document signing CA and
// every person's signing key live in root's own folder and never leave
// this process. hardyd asks for a person's certificate (issued on first
// use), for one SHA-256 digest to be signed with that person's current key,
// for the list of certificates, and for a revocation. There is no way to
// read a key or sign with an arbitrary one.
const (
	OpDocSignCert   = "docsign.cert"
	OpDocSignSign   = "docsign.sign"
	OpDocSignList   = "docsign.list"
	OpDocSignRevoke = "docsign.revoke"
	// OpDocSignAck: hardyd audited these restored (or refused) CA
	// fingerprints; they leave the state.
	OpDocSignAck = "docsign.ack"
)

// DocSignAckArgs lists the fingerprints hardyd audited.
type DocSignAckArgs struct {
	Fingerprints []string `json:"fingerprints"`
}

// DocSignCertArgs asks for a person's current certificate; Issue makes one
// when there's none (or it's due for renewal, or the name changed).
type DocSignCertArgs struct {
	Identity docsign.Identity `json:"identity"`
	Issue    bool             `json:"issue"`
}

// DocSignCertResult is the certificate (and the CA's), never a key.
// CACreated: this call made the CA (the first signing on this server).
type DocSignCertResult struct {
	Cert      docsign.CertInfo `json:"cert"`
	CAPEM     string           `json:"caPem"`
	Issued    bool             `json:"issued"`
	CACreated bool             `json:"caCreated"`
}

// DocSignSignArgs signs one SHA-256 digest with the person's current key,
// which must be the certificate with Serial.
type DocSignSignArgs struct {
	UserID   int64  `json:"userId"`
	Username string `json:"username"` // for the journal only
	Serial   string `json:"serial"`
	Digest   []byte `json:"digest"`
	// What is being signed, for the journal (hardyd's word): the file and
	// the SHA-256 of the PDF before signing.
	File     string `json:"file"`
	FileHash string `json:"fileHash"`
}

// DocSignSignResult is the raw signature.
type DocSignSignResult struct {
	Signature []byte `json:"signature"`
}

// DocSignRevokeArgs revokes a person's active certificates (UserID), or
// one certificate (Serial).
type DocSignRevokeArgs struct {
	UserID int64  `json:"userId,omitempty"`
	Serial string `json:"serial,omitempty"`
	By     string `json:"by"`
	// IssuedBefore: only certificates issued at or before it (with UserID).
	IssuedBefore *time.Time `json:"issuedBefore,omitempty"`
}

// DocSignRevokeResult lists what was revoked.
type DocSignRevokeResult struct {
	Revoked []docsign.CertInfo `json:"revoked"`
}

func docsignError(err error) error {
	switch {
	case errors.Is(err, docsign.ErrBadArgs):
		return Errorf(CodeBadArgs, "%v", err)
	case errors.Is(err, docsign.ErrNoCert), errors.Is(err, docsign.ErrRevoked), errors.Is(err, docsign.ErrMismatch):
		return Errorf(CodeForbidden, "%v", err)
	}
	return Errorf(CodeFailed, "document signing: %v", err)
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// RegisterDocSign adds the document signing operations; a is the
// authority over root's own folder (zfs.KeyDir/docsign on a server).
func RegisterDocSign(s *Server, a *docsign.Authority) {
	journal := s.Logger
	if journal == nil {
		journal = slog.Default()
	}
	if a.Log == nil {
		a.Log = journal
	}
	s.Handle(OpDocSignAck, func(ctx context.Context, raw json.RawMessage) (any, error) {
		var args DocSignAckArgs
		if err := json.Unmarshal(raw, &args); err != nil || len(args.Fingerprints) > docsign.MaxAck {
			return nil, Errorf(CodeBadArgs, "bad arguments")
		}
		for _, f := range args.Fingerprints {
			if !docsign.IsFingerprint(f) {
				return nil, Errorf(CodeBadArgs, "bad arguments: a fingerprint is 64 lower-case hex digits")
			}
		}
		if err := a.Ack(args.Fingerprints); err != nil {
			return nil, docsignError(err)
		}
		return struct{}{}, nil
	})
	s.Handle(OpDocSignCert, func(ctx context.Context, raw json.RawMessage) (any, error) {
		var args DocSignCertArgs
		if err := json.Unmarshal(raw, &args); err != nil {
			return nil, Errorf(CodeBadArgs, "bad arguments")
		}
		r, err := a.Cert(args.Identity, args.Issue)
		if r.CACreated {
			journal.Warn("AUDIT document signing: CA created", "for user", args.Identity.Username)
		}
		if err != nil {
			return nil, docsignError(err)
		}
		c := r.Cert
		if r.Issued {
			journal.Info("AUDIT document signing: certificate issued", "user", c.Username, "uid", c.UserID, "serial", c.Serial, "until", c.NotAfter)
		}
		return DocSignCertResult{Cert: c, CAPEM: r.CAPEM, Issued: r.Issued, CACreated: r.CACreated}, nil
	})
	s.Handle(OpDocSignSign, func(ctx context.Context, raw json.RawMessage) (any, error) {
		var args DocSignSignArgs
		if err := json.Unmarshal(raw, &args); err != nil {
			return nil, Errorf(CodeBadArgs, "bad arguments")
		}
		sig, err := a.SignDigest(args.UserID, args.Serial, args.Digest)
		if err != nil {
			journal.Warn("AUDIT document signing: refused", "uid", args.UserID, "serial", args.Serial, "err", err)
			return nil, docsignError(err)
		}
		journal.Info("AUDIT document signing: signed", "user (as hardyd says)", clip(args.Username, 64), "uid", args.UserID, "serial", args.Serial,
			"digest", hex.EncodeToString(args.Digest), "file (as hardyd says)", clip(args.File, 512), "file sha256", clip(args.FileHash, 64))
		return DocSignSignResult{Signature: sig}, nil
	})
	s.Handle(OpDocSignList, func(ctx context.Context, _ json.RawMessage) (any, error) {
		st, err := a.List()
		if err != nil {
			return nil, docsignError(err)
		}
		return st, nil
	})
	s.Handle(OpDocSignRevoke, func(ctx context.Context, raw json.RawMessage) (any, error) {
		var args DocSignRevokeArgs
		if err := json.Unmarshal(raw, &args); err != nil {
			return nil, Errorf(CodeBadArgs, "bad arguments")
		}
		var out []docsign.CertInfo
		var err error
		if args.IssuedBefore != nil {
			out, err = a.RevokeIssuedBefore(args.UserID, clip(args.By, 128), *args.IssuedBefore)
		} else {
			out, err = a.Revoke(args.UserID, args.Serial, clip(args.By, 128))
		}
		if err != nil {
			return nil, docsignError(err)
		}
		for _, c := range out {
			journal.Warn("AUDIT document signing: certificate revoked", "user", c.Username, "uid", c.UserID, "serial", c.Serial, "by (as hardyd says)", c.RevokedBy)
		}
		return DocSignRevokeResult{Revoked: out}, nil
	})
}
