package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/StuHelper/stuhelper-platform/migrate"
	"github.com/StuHelper/stuhelper-platform/outbox"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func openIsolatedTestPool(t *testing.T, prefix string) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("STUHELPER_OPEN_PLATFORM_TEST_DSN")
	if dsn == "" {
		t.Fatal("isolated PostgreSQL required")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("%s_%d", prefix, time.Now().UnixNano())
	if _, err := admin.Exec(ctx, `CREATE DATABASE `+name); err != nil {
		admin.Close()
		t.Fatal(err)
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		_, _ = admin.Exec(ctx, `DROP DATABASE `+name+` WITH (FORCE)`)
		admin.Close()
		t.Fatal(err)
	}
	cfg.ConnConfig.Database = name
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		_, _ = admin.Exec(ctx, `DROP DATABASE `+name+` WITH (FORCE)`)
		admin.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		_, _ = admin.Exec(context.Background(), `DROP DATABASE `+name+` WITH (FORCE)`)
		admin.Close()
	})
	return pool
}

func TestOpenPlatformGooseMigrationUpgradeAndTamperRejection(t *testing.T) {
	ctx := context.Background()
	pool := openIsolatedTestPool(t, "op_mig")

	// Apply real historical v0.1.40 DDL and seed legacy business rows.
	legacyDDL, err := os.ReadFile("testdata/legacy_v0140_schema.ddl")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, string(legacyDDL)); err != nil {
		t.Fatalf("apply legacy DDL: %v", err)
	}
	if _, err := pool.Exec(ctx, `
INSERT INTO open_platform.apps(id, owner_key, state, revision, secret_hash, document)
VALUES('app-legacy', 'dev-1', 'active', 2, 'hash', '{"id":"app-legacy","revision":2,"state":"active"}'::jsonb);
INSERT INTO open_platform.consents(id, owner_key, app_id, expires_at, document)
VALUES('con-legacy', 'user-1', 'app-legacy', now() + interval '1 hour', '{"View":{"application":{"revision":2}}}'::jsonb);
`); err != nil {
		t.Fatal(err)
	}

	// Run Migrate twice for idempotence.
	for range 2 {
		if err := Migrate(ctx, pool); err != nil {
			t.Fatalf("Migrate failed: %v", err)
		}
	}

	var appState string
	if err := pool.QueryRow(ctx, `SELECT state FROM open_platform.apps WHERE id='app-legacy'`).Scan(&appState); err != nil || appState != "active" {
		t.Fatalf("expected legacy app to survive upgrade, got state=%q err=%v", appState, err)
	}
	var backfilled int64
	if err := pool.QueryRow(ctx, `SELECT (document->>'AppRevision')::bigint FROM open_platform.consents WHERE id='con-legacy'`).Scan(&backfilled); err != nil || backfilled != 2 {
		t.Fatalf("expected legacy consent AppRevision=2, got %d err=%v", backfilled, err)
	}

	// Tamper actual migration SQL file bytes via fstest.MapFS and verify Migrate refuses startup.
	tamperedFS := fstest.MapFS{}
	entries, err := os.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("migrations", entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if entry.Name() == "00001_initial_schema.sql" {
			raw = append(raw, []byte("\n-- tampered\n")...)
		}
		tamperedFS["migrations/"+entry.Name()] = &fstest.MapFile{Data: raw}
	}
	if err := migrate.Up(ctx, pool, migrate.Options{
		Schema: "open_platform",
		FS:     tamperedFS,
		Dir:    "migrations",
	}); !errors.Is(err, migrate.ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch after SQL file tamper, got %v", err)
	}
}

func TestOpenPlatformOutboxLeaseTakeoverDeadLetterAndInbox(t *testing.T) {
	ctx := context.Background()
	pool := openIsolatedTestPool(t, "op_outbox")
	if err := Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	repo := &Repository{Pool: pool}
	q, err := repo.OutboxQueue()
	if err != nil {
		t.Fatal(err)
	}
	q.LeaseDuration = 2 * time.Second

	var evID string
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var e error
		evID, e = q.Enqueue(ctx, tx, outbox.Event{
			Topic:       "open_platform.notice.v1",
			AggregateID: "app-1",
			Revision:    1,
			Payload:     json.RawMessage(`{"app_id":"app-1"}`),
		})
		return e
	})
	if err != nil || evID == "" {
		t.Fatalf("Enqueue failed: id=%q err=%v", evID, err)
	}

	// Deliver callback runs without holding open DB transaction lock on outbox_events.
	var delivered atomic.Int32
	n, err := q.RelayBatch(ctx, pool, 10, func(cbCtx context.Context, ev outbox.Event) error {
		var lockCount int
		if e := pool.QueryRow(cbCtx, `SELECT count(*) FROM pg_locks WHERE relation = 'open_platform.outbox_events'::regclass AND mode LIKE '%Exclusive%'`).Scan(&lockCount); e != nil {
			return e
		}
		if lockCount != 0 {
			return fmt.Errorf("unexpected exclusive lock during deliver: %d", lockCount)
		}
		delivered.Add(1)
		return nil
	})
	if err != nil || n != 1 || delivered.Load() != 1 {
		t.Fatalf("RelayBatch failed: n=%d delivered=%d err=%v", n, delivered.Load(), err)
	}

	// Prune delivered outbox rows via SECURITY DEFINER helper.
	if _, err := pool.Exec(ctx, `UPDATE open_platform.outbox_events SET sent_at = now() - interval '2 hours' WHERE id = $1`, evID); err != nil {
		t.Fatal(err)
	}
	pruned, err := repo.PruneDeliveredOutbox(ctx, time.Now().Add(-time.Hour), 100)
	if err != nil || pruned != 1 {
		t.Fatalf("PruneDeliveredOutbox expected 1, got %d err=%v", pruned, err)
	}

	// Simulate expired lease takeover + dead letter + manual replay.
	var evID2 string
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var e error
		evID2, e = q.Enqueue(ctx, tx, outbox.Event{
			Topic:       "open_platform.notice.v1",
			AggregateID: "app-2",
			Revision:    1,
			Payload:     json.RawMessage(`{"app_id":"app-2"}`),
		})
		return e
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE open_platform.outbox_events SET status='delivering', lease_owner='crashed-worker', lease_until=clock_timestamp() - interval '5 seconds', first_failed_at=clock_timestamp() - interval '25 hours' WHERE id=$1`, evID2); err != nil {
		t.Fatal(err)
	}
	n, err = q.RelayBatch(ctx, pool, 10, func(context.Context, outbox.Event) error {
		return errors.New("should dead-letter before deliver")
	})
	if err != nil || n != 1 {
		t.Fatalf("expected dead-letter transition, got n=%d err=%v", n, err)
	}
	var status string
	if err := pool.QueryRow(ctx, `SELECT status FROM open_platform.outbox_events WHERE id=$1`, evID2).Scan(&status); err != nil || status != "dead_letter" {
		t.Fatalf("expected dead_letter, got %q err=%v", status, err)
	}
	if err := q.RequeueDeadLetter(ctx, pool, evID2); err != nil {
		t.Fatalf("RequeueDeadLetter failed: %v", err)
	}
	n, err = q.RelayBatch(ctx, pool, 10, func(context.Context, outbox.Event) error { return nil })
	if err != nil || n != 1 {
		t.Fatalf("expected redelivery after RetryDeadLetter, got n=%d err=%v", n, err)
	}

	// Inbox dedupe and stale revision protection.
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		dup, e := q.RecordInbox(ctx, tx, evID, "closure:user-1", 2)
		if e != nil || dup {
			t.Fatalf("first RecordInbox: dup=%v err=%v", dup, e)
		}
		dup, e = q.RecordInbox(ctx, tx, evID, "closure:user-1", 2)
		if e != nil || !dup {
			t.Fatalf("duplicate RecordInbox: dup=%v err=%v", dup, e)
		}
		_, e = q.RecordInbox(ctx, tx, evID2, "closure:user-1", 1)
		if !errors.Is(e, outbox.ErrStaleRevision) {
			t.Fatalf("stale RecordInbox expected ErrStaleRevision, got %v", e)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Verify Cleanup automatically prunes delivered outbox rows older than 90 days.
	if _, err := pool.Exec(ctx, `UPDATE open_platform.outbox_events SET sent_at = now() - interval '91 days' WHERE id = $1`, evID2); err != nil {
		t.Fatal(err)
	}
	cleaned, err := repo.Cleanup(ctx, time.Now().UTC(), 100)
	if err != nil || cleaned < 1 {
		t.Fatalf("Cleanup expected to prune expired delivered outbox row, got %d err=%v", cleaned, err)
	}
	var remaining int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM open_platform.outbox_events WHERE id = $1`, evID2).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("expected evID2 pruned by Cleanup, got remaining=%d err=%v", remaining, err)
	}
	if q.WorkerID == "" {
		t.Fatal("expected generated worker id")
	}
}
