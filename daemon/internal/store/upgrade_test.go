package store

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// v040LastMigration is the newest migration in HardlineOS v0.4.0, the last
// release (migrations 0001-0010, unchanged since).
const v040LastMigration = 10

// A database as v0.4.0 left it, with a row in every table, takes every
// later migration in one go and keeps its rows (the CI upgrade test does
// the same on a real server; this finds a broken migration in seconds).
func TestUpgradeFromV040(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "hardyd.db")
	sqlDB, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	sqlDB.SetMaxOpenConns(1) // one connection, so foreign_keys=OFF sticks while filling
	old := &DB{DB: sqlDB, path: path}
	if err := old.migrateTo(ctx, v040LastMigration); err != nil {
		t.Fatal(err)
	}
	var max int
	if err := sqlDB.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&max); err != nil || max != v040LastMigration {
		t.Fatalf("old schema at %d (%v)", max, err)
	}
	if _, err := sqlDB.ExecContext(ctx, `PRAGMA foreign_keys = OFF`); err != nil {
		t.Fatal(err)
	}
	tables := tableNames(t, sqlDB)
	for _, tbl := range tables {
		fillRow(t, sqlDB, tbl)
	}
	before := map[string]int{}
	for _, tbl := range tables {
		before[tbl] = count(t, sqlDB, tbl)
	}
	sqlDB.Close()

	db, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("open the v0.4.0 database with every migration: %v", err)
	}
	defer db.Close()
	migs, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range migs {
		var n int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, m.version).Scan(&n); err != nil || n != 1 {
			t.Errorf("migration %s not recorded (%v)", m.name, err)
		}
	}
	for _, tbl := range tables {
		if got := count(t, db.DB, tbl); got < before[tbl] {
			t.Errorf("table %s: %d rows before the upgrade, %d after", tbl, before[tbl], got)
		}
	}
	// The administrator and the session made by v0.4.0 still read through
	// the columns two-factor sign-in added.
	var mfa int
	if err := db.QueryRowContext(ctx, `SELECT mfa FROM sessions LIMIT 1`).Scan(&mfa); err != nil || mfa != 0 {
		t.Errorf("an old session: mfa %d, %v", mfa, err)
	}
}

func tableNames(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name != 'schema_migrations' ORDER BY rowid`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		out = append(out, n)
	}
	return out
}

func count(t *testing.T, db *sql.DB, tbl string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM "` + tbl + `"`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// fillRow inserts one row with a value for every column that has no
// default (foreign keys are off while filling; ids are 1 or "1").
func fillRow(t *testing.T, db *sql.DB, tbl string) {
	t.Helper()
	var create string
	if err := db.QueryRow(`SELECT sql FROM sqlite_master WHERE name = ?`, tbl).Scan(&create); err != nil {
		t.Fatal(err)
	}
	rows, err := db.Query(`PRAGMA table_info("` + tbl + `")`)
	if err != nil {
		t.Fatal(err)
	}
	var cols, vals []string
	for rows.Next() {
		var cid, notNull, pk int
		var name, typ string
		var def sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notNull, &def, &pk); err != nil {
			t.Fatal(err)
		}
		if def.Valid && pk == 0 {
			continue
		}
		v := "'1'"
		switch u := strings.ToUpper(typ); {
		case strings.Contains(u, "INT"):
			v = "1"
		case strings.Contains(u, "BLOB"):
			v = "x'00'"
		case strings.Contains(u, "REAL"):
			v = "1.0"
		case strings.HasSuffix(name, "_at") || strings.Contains(name, "expires"):
			v = "'2026-10-27T00:00:00.000Z'"
		case strings.Contains(name, "json") || name == "items" || name == "scopes" || name == "redirect_uris" || name == "groups":
			v = "'[]'"
		}
		// A CHECK (col IN ('a', ...)) or (col BETWEEN n AND m) gets its first allowed value.
		if m := regexp.MustCompile(`\b` + name + `\s+IN\s*\(\s*('[^']*'|\d+)`).FindStringSubmatch(create); m != nil {
			v = m[1]
		} else if m := regexp.MustCompile(`\b` + name + `\s+BETWEEN\s+(\d+)`).FindStringSubmatch(create); m != nil {
			v = m[1]
		}
		cols = append(cols, `"`+name+`"`)
		vals = append(vals, v)
	}
	rows.Close()
	q := fmt.Sprintf(`INSERT INTO "%s" (%s) VALUES (%s)`, tbl, strings.Join(cols, ", "), strings.Join(vals, ", "))
	if _, err := db.Exec(q); err != nil {
		t.Fatalf("v0.4.0 row for %s: %s: %v", tbl, q, err)
	}
}
