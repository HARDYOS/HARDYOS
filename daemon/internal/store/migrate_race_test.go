package store

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
)

// hardyd and hardyctl (the first-boot setup code) open the database at
// the same time after an update: both must succeed, each migration
// applied once.
func TestConcurrentOpenMigratesOnce(t *testing.T) {
	ctx := context.Background()
	for round := 0; round < 5; round++ {
		path := filepath.Join(t.TempDir(), "hardyd.db")
		var wg sync.WaitGroup
		errs := make([]error, 4)
		dbs := make([]*DB, 4)
		for i := range errs {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				dbs[i], errs[i] = Open(ctx, path)
			}(i)
		}
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("round %d, opener %d: %v", round, i, err)
			}
		}
		migs, _ := loadMigrations()
		var n int
		if err := dbs[0].QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != len(migs) {
			t.Fatalf("%d migrations recorded, want %d", n, len(migs))
		}
		for _, db := range dbs {
			db.Close()
		}
	}
}
