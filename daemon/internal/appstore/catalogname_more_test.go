package appstore

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hardyos/hardyos/daemon/internal/store"
)

// Review of #60, Low 1: ASCII and Greek look-alikes of I, l, O and S.
func TestCatalogNameRefusesLookalikeLetters(t *testing.T) {
	for _, name := range []string{"HardIineOS", "Hardl1neOS", "Hardline0S", "Hardy0S", "HardyO5", "HardΙineOS", "HARDLlNE OS", "hardyos!", "HardlıneOS", "HardlǀneOS"} {
		if err := checkCatalogName(name); err == nil || !strings.Contains(err.Error(), "HardlineOS") {
			t.Errorf("accepted %q (err %v)", name, err)
		}
	}
}

// Review of #60, Low 2: Latin mixed with look-alike scripts, small capitals
// and flag letters.
func TestCatalogNameRefusesMixedScripts(t *testing.T) {
	for name, why := range map[string]string{
		"Hardyօs":          "Armenian o",
		"ᎻardyOS":          "Cherokee H",
		"ʜardyOS":          "small capital H",
		"\U0001F1EDardyOS": "regional indicator H",
		"Friеnds":          "Cyrillic e in a Latin word",
		"Αpps for home":    "Greek capital Alpha",
		"Hoᴍe apps":        "small capital M",
	} {
		if err := checkCatalogName(name); err == nil {
			t.Errorf("accepted %q (%s)", name, why)
		}
	}
}

func TestCatalogNameAcceptsSingleScriptNames(t *testing.T) {
	for _, name := range []string{
		"Каталог друзей", "Ελληνικές εφαρμογές", "Հայկական հավելվածներ", "家族のアプリ", "Tokyo 東京 apps",
		"Friends' apps 2", "Apps \U0001F3AE", "HardyOS community apps", "Hardline OS extras", "Café apps",
	} {
		if err := checkCatalogName(name); err != nil {
			t.Errorf("refused %q: %v", name, err)
		}
	}
}

func TestSameCatalogName(t *testing.T) {
	for _, c := range []struct {
		a, b string
		same bool
	}{
		{"Friends", "Friеnds", true}, // Cyrillic е
		{"Friends", "FRIENDS!", true},
		{"Friends", "Fr1ends", false}, // digits aren't read as letters for duplicates
		{"Mail", "Mall", false},
		{"MAIL", "Mall", false},
		{"Lab10", "LabIO", false},
		{"Lab10", "lab10", true},
		{"Friends", "Frіends", true}, // Cyrillic і
		{"Friends", "ꓝꓣiends", true}, // Lisu F and R
		{"Cafe apps", "Café apps", true},
		{"Friends", "Ｆｒｉｅｎｄｓ", true}, // full-width
		{"Friends", "Friend", false},
		{"★", "★", true},
		{"★", "☆", false},
	} {
		if got := sameCatalogName(c.a, c.b); got != c.same {
			t.Errorf("sameCatalogName(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

func catalogServer(t *testing.T, index string) (*httptest.Server, string) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(index))
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL + "/index.json")
	return srv, u.String()
}

func catalogDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func storeCatalog(t *testing.T, db *store.DB, rawURL, name string) {
	t.Helper()
	if _, err := db.ExecContext(context.Background(), `INSERT INTO app_catalogs (url, name, added_at, added_by, fetched_at, last_error, local_network, index_json)
		VALUES (?, ?, ?, 'alice', ?, '', 1, '{"apps":[]}')`, rawURL, name, store.Now(), store.Now()); err != nil {
		t.Fatal(err)
	}
}

// A catalog that renames itself in its index keeps the name it was imported
// under, even when the new one is reserved.
func TestRefreshKeepsTheImportedName(t *testing.T) {
	ctx := context.Background()
	db := catalogDB(t)
	srv, u := catalogServer(t, `{"name":"HardlineOS","apps":[]}`)
	storeCatalog(t, db, u, "Friends")
	s := &Store{DB: db, Client: srv.Client()}
	cs, err := s.Catalogs(ctx)
	if err != nil || len(cs) != 1 {
		t.Fatalf("catalogs: %v %v", cs, err)
	}
	c, err := s.RefreshCatalog(ctx, cs[0].ID)
	if err != nil || c.Name != "Friends" {
		t.Fatalf("refresh: %+v %v", c, err)
	}
}

// A new import that looks like an existing catalog's name is refused;
// existing look-alike pairs keep working (nothing re-checks them).
func TestImportRefusesLookalikeOfExistingCatalog(t *testing.T) {
	ctx := context.Background()
	db := catalogDB(t)
	srv, u := catalogServer(t, `{"name":"Fríends","apps":[]}`)
	storeCatalog(t, db, "https://old.example/index.json", "Friends")
	storeCatalog(t, db, "https://older.example/index.json", "FRIENDS!") // from before: still listed
	s := &Store{DB: db, Client: srv.Client()}
	_, err := s.AddCatalog(ctx, u, "alice", true)
	if err == nil || !strings.Contains(err.Error(), "looks the same") {
		t.Fatalf("err = %v, want the look-alike refused", err)
	}
	if cs, _ := s.Catalogs(ctx); len(cs) != 2 {
		t.Fatalf("catalogs = %d, want the 2 existing", len(cs))
	}
}

// Review of #61-#68, Low: Lisu, Coptic and Canadian Syllabics look-alikes
// and vertical bars for l still spelled the reserved names.
func TestCatalogNameRefusesOtherScriptLookalikes(t *testing.T) {
	for name, why := range map[string]string{
		"ꓧꓮꓣꓓꓡꓲꓠꓰꓳꓢ":  "all Lisu",
		"ꓧꓮꓣꓓꓬꓳꓢ":     "HardyOS in Lisu",
		"ⲎⲀrdlineOS":  "Coptic H and A",
		"ⲎⲀrdyOS":     "Coptic H and A in HardyOS",
		"ᕼardyOS":     "Canadian Syllabics H",
		"Hard|ineOS":  "vertical line for l",
		"Hard｜ineOS":  "full-width vertical line",
		"Hard∣ineOS":  "divides sign",
		"Hard│ineOS":  "box-drawing vertical",
		"HardꓲineOS":  "Lisu I",
		"Hardline ꓳS": "Lisu O",
	} {
		if err := checkCatalogName(name); err == nil {
			t.Errorf("accepted %q (%s)", name, why)
		}
	}
}

// Latin with any other script's letters is refused, not just the scripts
// known to have look-alikes; Japanese, Chinese and Korean mixes aren't.
func TestCatalogNameRefusesLatinWithAnyOtherScript(t *testing.T) {
	for name, why := range map[string]string{
		"ꓝriends apps": "Lisu F",
		"Ⲁpps":         "Coptic A",
		"ᑭhotos":       "Canadian Syllabics P",
		"Apps שלום":    "Hebrew",
		"Apps ⴰⴱ":      "Tifinagh",
		"Apps あ ㄅ":     "Hiragana with Bopomofo",
	} {
		if err := checkCatalogName(name); err == nil {
			t.Errorf("accepted %q (%s)", name, why)
		}
	}
	for _, name := range []string{"Tokyo 東京 apps", "Anime アニメ apps", "Seoul 서울 apps", "Taipei 臺北 ㄅㄆ", "ⲀⲠⲠⲤ", "ᐊᐳᐸ", "שלום 2"} {
		if err := checkCatalogName(name); err != nil {
			t.Errorf("refused %q: %v", name, err)
		}
	}
}
