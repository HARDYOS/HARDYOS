// Package webauthntest is a small software authenticator for tests: it
// answers navigator.credentials.create and get the way a browser and a
// passkey would (attestation "none", ES256), so the server's WebAuthn
// checks run for real. Only tests import it.
package webauthntest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
)

var b64 = base64.RawURLEncoding

// Authenticator holds passkeys in memory.
type Authenticator struct {
	// AAGUID is the model id it reports.
	AAGUID [16]byte
	// UV: it verifies the person (PIN, fingerprint) and says so.
	UV bool
	// Synced: its passkeys are backup-eligible (and backed up).
	Synced bool
	// NoUserHandle leaves the user handle out of assertions.
	NoUserHandle bool
	creds        []*Cred
}

// Cred is one passkey.
type Cred struct {
	ID         []byte
	RPID       string
	UserHandle []byte
	Key        *ecdsa.PrivateKey
	// Counter is the signature counter; it goes up by one per assertion
	// unless FixedCounter is set.
	Counter      uint32
	FixedCounter bool
}

// New is an authenticator that verifies the person.
func New() *Authenticator {
	a := &Authenticator{UV: true}
	copy(a.AAGUID[:], []byte("hardyos-testauth"))
	return a
}

// Creds are its passkeys.
func (a *Authenticator) Creds() []*Cred { return a.creds }

func (a *Authenticator) flags(at bool) byte {
	f := byte(0x01) // UP
	if a.UV {
		f |= 0x04
	}
	if a.Synced {
		f |= 0x08 | 0x10
	}
	if at {
		f |= 0x40
	}
	return f
}

type creationOptions struct {
	Challenge string `json:"challenge"`
	RP        struct {
		ID string `json:"id"`
	} `json:"rp"`
	User struct {
		ID string `json:"id"`
	} `json:"user"`
	Exclude []struct {
		ID string `json:"id"`
	} `json:"excludeCredentials"`
}

func clientData(typ, challenge, origin string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": origin, "crossOrigin": false})
	return b
}

// Create answers navigator.credentials.create({publicKey: options}) made
// on a page at origin, and returns the PublicKeyCredential as JSON.
func (a *Authenticator) Create(options []byte, origin string) ([]byte, error) {
	var o creationOptions
	if err := json.Unmarshal(options, &o); err != nil {
		return nil, err
	}
	for _, ex := range o.Exclude {
		for _, c := range a.creds {
			if b64.EncodeToString(c.ID) == ex.ID {
				return nil, errors.New("InvalidStateError: already registered")
			}
		}
	}
	handle, err := b64.DecodeString(o.User.ID)
	if err != nil {
		return nil, fmt.Errorf("user id: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	c := &Cred{ID: id, RPID: o.RP.ID, UserHandle: handle, Key: key}
	a.creds = append(a.creds, c)
	pub := key.PublicKey
	x, y := make([]byte, 32), make([]byte, 32)
	pub.X.FillBytes(x)
	pub.Y.FillBytes(y)
	cose, err := webauthncbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	if err != nil {
		return nil, err
	}
	rpHash := sha256.Sum256([]byte(o.RP.ID))
	auth := append([]byte{}, rpHash[:]...)
	auth = append(auth, a.flags(true))
	auth = binary.BigEndian.AppendUint32(auth, 0)
	auth = append(auth, a.AAGUID[:]...)
	auth = binary.BigEndian.AppendUint16(auth, uint16(len(id)))
	auth = append(auth, id...)
	auth = append(auth, cose...)
	att, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": auth})
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{
		"id": b64.EncodeToString(id), "rawId": b64.EncodeToString(id), "type": "public-key",
		"authenticatorAttachment": "platform", "clientExtensionResults": map[string]any{},
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(clientData("webauthn.create", o.Challenge, origin)),
			"attestationObject": b64.EncodeToString(att),
			"transports":        []string{"internal", "hybrid"},
		},
	})
}

type requestOptions struct {
	Challenge string `json:"challenge"`
	RPID      string `json:"rpId"`
	Allow     []struct {
		ID string `json:"id"`
	} `json:"allowCredentials"`
}

// Get answers navigator.credentials.get({publicKey: options}) made on a
// page at origin with the first matching passkey (allowCredentials, or
// any for the relying party when it's empty).
func (a *Authenticator) Get(options []byte, origin string) ([]byte, error) {
	var o requestOptions
	if err := json.Unmarshal(options, &o); err != nil {
		return nil, err
	}
	var c *Cred
	for _, cand := range a.creds {
		if cand.RPID != o.RPID {
			continue
		}
		if len(o.Allow) == 0 {
			c = cand
			break
		}
		for _, al := range o.Allow {
			if al.ID == b64.EncodeToString(cand.ID) {
				c = cand
			}
		}
		if c != nil {
			break
		}
	}
	if c == nil {
		return nil, errors.New("NotAllowedError: no passkey for this site")
	}
	return a.Assert(c, o.Challenge, o.RPID, origin)
}

// Assert signs an assertion with c for challenge (as the options carried
// it), relying party rpID, on a page at origin.
func (a *Authenticator) Assert(c *Cred, challenge, rpID, origin string) ([]byte, error) {
	if !c.FixedCounter {
		c.Counter++
	}
	rpHash := sha256.Sum256([]byte(rpID))
	auth := append([]byte{}, rpHash[:]...)
	auth = append(auth, a.flags(false))
	auth = binary.BigEndian.AppendUint32(auth, c.Counter)
	cd := clientData("webauthn.get", challenge, origin)
	cdHash := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, auth...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, c.Key, digest[:])
	if err != nil {
		return nil, err
	}
	resp := map[string]any{
		"clientDataJSON":    b64.EncodeToString(cd),
		"authenticatorData": b64.EncodeToString(auth),
		"signature":         b64.EncodeToString(sig),
	}
	if !a.NoUserHandle {
		resp["userHandle"] = b64.EncodeToString(c.UserHandle)
	}
	return json.Marshal(map[string]any{
		"id": b64.EncodeToString(c.ID), "rawId": b64.EncodeToString(c.ID), "type": "public-key",
		"authenticatorAttachment": "platform", "clientExtensionResults": map[string]any{}, "response": resp,
	})
}

// ChallengeOf is the challenge in options (to replay or tamper with in
// tests).
func ChallengeOf(options []byte) string {
	var o struct {
		Challenge string `json:"challenge"`
	}
	_ = json.Unmarshal(options, &o)
	return o.Challenge
}
