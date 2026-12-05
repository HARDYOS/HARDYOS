package appstore

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"

	"github.com/hardyos/hardyos/daemon/internal/store"
)

func TestCatalogNameRefusesReservedNamesHoweverWritten(t *testing.T) {
	for name, why := range map[string]string{
		"HardlineOS":             "plain",
		"hardyos":                "old name, lower case",
		"Hardline OS":            "a space",
		"Hardy-OS":               "punctuation",
		"Hard\u200bline\u200bOS": "zero-width spaces",
		"\ufeffHardyOS":          "U+FEFF",
		"\u202eSOenildraH":       "right-to-left override",
		"Hardline\u2060OS":       "word joiner",
		"Hardline\u00adOS":       "soft hyphen",
		"Hard\u034flineOS":       "combining grapheme joiner",
		"HardlineOS\ufe0f":       "variation selector",
		"Ｈａｒｄｌｉｎｅ ＯＳ":            "full-width letters",
		"НardlineОЅ":             "Cyrillic Н, О, Ѕ",
		"HаrdlinеOS":             "Cyrillic а and е",
		"HardlineΟS":             "Greek Ο",
		"ℍ𝕒𝕣𝕕𝕝𝕚𝕟𝕖𝕆𝕊": "mathematical letters (NFKC)",
		"Hárdline OS": "an accent",
	} {
		if err := checkCatalogName(name); err == nil {
			t.Errorf("accepted %q (%s)", name, why)
		}
	}
}

func TestCatalogNameAcceptsOrdinaryNames(t *testing.T) {
	for _, name := range []string{"Friends' apps", "Hardline OS extras", "HardyOS community apps", "Ünïcode Äpps", "Каталог друзей", "家族のアプリ"} {
		if err := checkCatalogName(name); err != nil {
			t.Errorf("refused %q: %v", name, err)
		}
	}
}

// A catalog imported under 0.4.0 whose index says a name that's reserved
// now keeps refreshing under the name it was imported with (decision 571);
// a new import of it is refused.
func TestReservedNameCatalogFromBeforeKeepsRefreshing(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"name":"HardlineOS","apps":[]}`))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL + "/index.json")
	if _, err := db.ExecContext(ctx, `INSERT INTO app_catalogs (url, name, added_at, added_by, fetched_at, last_error, local_network, index_json)
		VALUES (?, 'HardlineOS', ?, 'alice', ?, '', 1, '{"name":"HardlineOS","apps":[]}')`, u.String(), store.Now(), store.Now()); err != nil {
		t.Fatal(err)
	}
	s := &Store{DB: db, Client: srv.Client()}
	cs, err := s.Catalogs(ctx)
	if err != nil || len(cs) != 1 {
		t.Fatalf("catalogs: %v %v", cs, err)
	}
	c, err := s.RefreshCatalog(ctx, cs[0].ID)
	if err != nil || c.Name != "HardlineOS" || c.LastError != "" {
		t.Fatalf("refresh: %+v %v", c, err)
	}
	if _, err := s.RemoveCatalog(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddCatalog(ctx, u.String(), "alice", true); err == nil {
		t.Fatal("imported a new catalog called HardlineOS")
	}
}
