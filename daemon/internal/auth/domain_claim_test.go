package auth

import (
	"context"
	"errors"
	"testing"
)

// anchorRecorder is an IdentityAnchor that records what it is given.
type anchorRecorder struct{ got []string }

func (a *anchorRecorder) CheckAnchor(_ context.Context, _ *User, anchor string, _ bool) error {
	a.got = append(a.got, anchor)
	return nil
}

func (a *anchorRecorder) RecordedAnchor(context.Context, int64) (string, error) { return "", nil }

// A claimed sign-in records the account's identity only while the account
// read again is the object the claim is for (decision 591).
func TestClaimedSignInChecksObjectGUID(t *testing.T) {
	s, f := newSignIn(t)
	ctx := context.Background()
	a := f.add("emma", "random-unknown")
	a.Enabled = false
	a.ObjectGUID = "00000001-aaaa-bbbb-cccc-dddddddddddd"
	rec := &anchorRecorder{}
	s.Anchor = rec
	claimGUID := a.ObjectGUID
	s.Claim = func(_ context.Context, name, pw string) (string, bool) {
		return claimGUID, name == "emma" && pw == "Chosen-Passw0rd!"
	}
	if _, err := s.Authenticate(ctx, "emma", "Chosen-Passw0rd!"); err != nil {
		t.Fatalf("claimed sign-in: %v", err)
	}
	if len(rec.got) != 1 {
		t.Fatalf("anchors recorded: %v", rec.got)
	}
	// The name now holds another object than the claim checked.
	claimGUID = "00000002-aaaa-bbbb-cccc-dddddddddddd"
	if _, err := s.Authenticate(ctx, "emma", "Chosen-Passw0rd!"); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("sign-in of another object = %v", err)
	}
	claimGUID = ""
	if _, err := s.Authenticate(ctx, "emma", "Chosen-Passw0rd!"); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("sign-in without a GUID = %v", err)
	}
	if len(rec.got) != 1 {
		t.Fatalf("an anchor was recorded for another object: %v", rec.got)
	}
}
