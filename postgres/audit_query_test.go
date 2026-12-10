package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	a "github.com/StuHelper/stuhelper-open-platform/auditquery"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"os"
	"strings"
	"testing"
	"time"
)

func TestPublicAuditQuery(t *testing.T) {
	dsn := os.Getenv("STUHELPER_OPEN_PLATFORM_TEST_DSN")
	if dsn == "" {
		t.Skip("isolated PostgreSQL required")
	}
	cfg, e := pgx.ParseConfig(dsn)
	if e != nil {
		t.Fatal(e)
	}
	admin, e := sql.Open("pgx", cfg.ConnString())
	if e != nil {
		t.Fatal(e)
	}
	defer admin.Close()
	name := fmt.Sprintf("audit_l_%d", time.Now().UnixNano())
	if _, e = admin.Exec(`CREATE DATABASE ` + name); e != nil {
		t.Fatal(e)
	}
	defer admin.Exec(`DROP DATABASE ` + name + ` WITH (FORCE)`)
	ownerCfg, e := pgxpool.ParseConfig(dsn)
	if e != nil {
		t.Fatal(e)
	}
	ownerCfg.ConnConfig.Database = name
	ownerPool, e := pgxpool.NewWithConfig(context.Background(), ownerCfg)
	if e != nil {
		t.Fatal(e)
	}
	defer ownerPool.Close()
	db := stdlib.OpenDBFromPool(ownerPool)
	defer db.Close()
	if e = Migrate(context.Background(), ownerPool); e != nil {
		t.Fatal(e)
	}
	role := name + "_reader"
	if _, e = admin.Exec(`CREATE ROLE ` + role + ` LOGIN`); e != nil {
		t.Fatal(e)
	}
	defer admin.Exec(`DROP ROLE ` + role)
	defer admin.Exec(`DROP DATABASE ` + name + ` WITH (FORCE)`)
	if _, e = db.Exec(`GRANT USAGE ON SCHEMA open_platform TO ` + role + `; GRANT SELECT ON open_platform.events,open_platform.audit_retention TO ` + role); e != nil {
		t.Fatal(e)
	}
	runtimeCfg, e := pgxpool.ParseConfig(dsn)
	if e != nil {
		t.Fatal(e)
	}
	runtimeCfg.ConnConfig.Database = name
	runtimeCfg.ConnConfig.User = role
	runtimePool, e := pgxpool.NewWithConfig(context.Background(), runtimeCfg)
	if e != nil {
		t.Fatal(e)
	}
	defer runtimePool.Close()
	if _, e = runtimePool.Exec(context.Background(), `DELETE FROM open_platform.events`); e == nil {
		t.Fatal("runtime reader can delete audit")
	}
	ctx := context.Background()
	repo := &Repository{Pool: runtimePool}
	at := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Hour)
	put := func(tx interface {
		ExecContext(context.Context, string, ...any) (sql.Result, error)
		QueryRowContext(context.Context, string, ...any) *sql.Row
	}, id, school string, when time.Time) string {
		t.Helper()
		if e := tx.QueryRowContext(ctx, `INSERT INTO open_platform.events(actor,kind,object_id,operation,created_at) VALUES('actor','changed','target','DO_NOT_EXPOSE',$1::timestamptz) RETURNING id::text`, when).Scan(&id); e != nil {
			t.Fatal(e)
		}
		return id
	}
	first := put(db, "a", "school", at)
	second := put(db, "b", "school", at)
	put(db, "c", "other", at.Add(-time.Minute))
	late, e := db.Begin()
	if e != nil {
		t.Fatal(e)
	}
	defer late.Rollback()
	put(late, "late", "school", at.Add(-time.Second))
	q := a.Request{Scopes: []a.Scope{{School: "*", Group: "*", Module: "open-platform"}}, Until: at.Add(time.Hour), Limit: 1}
	page, e := repo.ReadAudit(ctx, q)
	if e != nil || len(page.Records) != 1 || page.Snapshot == "" {
		t.Fatal(page, e)
	}
	r := page.Records[0]
	if r.ID != second || r.Result != "unknown" || r.Reason != "" || r.Target != "target" {
		t.Fatal(r, first)
	}
	raw, _ := json.Marshal(page)
	if strings.Contains(string(raw), "DO_NOT_EXPOSE") {
		t.Fatal("private data exposed")
	}
	if e = late.Commit(); e != nil {
		t.Fatal(e)
	}
	put(db, "backdated", "school", at.Add(-time.Second))
	q.Snapshot = page.Snapshot
	q.Before = &a.Position{Time: r.CreatedAt, Source: r.Source, ID: r.ID}
	q.Limit = 101
	rest, e := repo.ReadAudit(ctx, q)
	if e != nil || len(rest.Records) != 2 || rest.Records[0].ID != first {
		t.Fatal(rest, e)
	}
	for _, v := range rest.Records {
		if v.ID == "late" || v.ID == "backdated" {
			t.Fatal(v)
		}
	}
	q.Snapshot = ""
	q.Before = nil
	q.Actor = "missing"
	empty, e := repo.ReadAudit(ctx, q)
	if e != nil || len(empty.Records) != 0 {
		t.Fatal(empty, e)
	}
	q.Actor = r.Actor
	q.Target = "target"
	q.Action = "changed"
	q.From = at
	q.Until = at.Add(time.Microsecond)
	filtered, e := repo.ReadAudit(ctx, q)
	if e != nil || len(filtered.Records) != 2 {
		t.Fatal(filtered, e)
	}
	q.Target = "missing"
	empty, e = repo.ReadAudit(ctx, q)
	if e != nil || len(empty.Records) != 0 {
		t.Fatal(empty, e)
	}
	q.Target = "target"
	q.Action = "missing"
	empty, e = repo.ReadAudit(ctx, q)
	if e != nil || len(empty.Records) != 0 {
		t.Fatal(empty, e)
	}
	q.Action = "changed"
	for _, scope := range []a.Scope{{School: "missing", Group: "*", Module: "open-platform"}, {School: "*", Group: "group", Module: "open-platform"}, {School: "*", Group: "*", Module: "other"}} {
		q.Scopes = []a.Scope{scope}
		empty, e = repo.ReadAudit(ctx, q)
		if e != nil || len(empty.Records) != 0 {
			t.Fatal(empty, e)
		}
	}
	q.Scopes = []a.Scope{{School: "school", Group: "*", Module: "open-platform"}}
	scoped, e := repo.ReadAudit(ctx, q)
	if e != nil || len(scoped.Records) != 0 {
		t.Fatal(scoped, e)
	}
	q.Scopes = []a.Scope{{School: "missing", Group: "*", Module: "open-platform"}, {School: "*", Group: "*", Module: "open-platform"}}
	union, e := repo.ReadAudit(ctx, q)
	if e != nil || len(union.Records) != 2 {
		t.Fatal(union, e)
	}
	q.Before = &a.Position{Time: at, Source: "zzzz", ID: "last"}
	cross, e := repo.ReadAudit(ctx, q)
	if e != nil || len(cross.Records) != 2 {
		t.Fatal(cross, e)
	}
	q.Before.Source = "aaaa"
	cross, e = repo.ReadAudit(ctx, q)
	if e != nil || len(cross.Records) != 0 {
		t.Fatal(cross, e)
	}
	q.Before = nil
	q.Scopes = nil
	empty, e = repo.ReadAudit(ctx, q)
	if e != nil || len(empty.Records) != 0 {
		t.Fatal(empty, e)
	}
	q.Scopes = []a.Scope{{School: "*", Group: "*", Module: "open-platform"}}
	q.Snapshot = page.Snapshot
	if _, e = db.Exec(`DELETE FROM open_platform.events WHERE false`); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(`UPDATE open_platform.events SET reason=reason WHERE false`); e != nil {
		t.Fatal(e)
	}
	if _, e = repo.ReadAudit(ctx, q); e != nil {
		t.Fatal("zero-row delete or update invalidated snapshot:", e)
	}
	if _, e = db.Exec(`UPDATE open_platform.events SET reason='reviewed',result='success'`); e != nil {
		t.Fatal(e)
	}
	if _, e = repo.ReadAudit(ctx, q); e == nil {
		t.Fatal("update must invalidate snapshot")
	}
	q.Snapshot = ""
	summary, e := repo.ReadAudit(ctx, q)
	if e != nil || len(summary.Records) != 2 || summary.Records[0].Reason != "reviewed" || summary.Records[0].Result != "success" {
		t.Fatal(summary, e)
	}
	q.Snapshot = summary.Snapshot
	if _, e = db.Exec(`DELETE FROM open_platform.events`); e != nil {
		t.Fatal(e)
	}
	if _, e = repo.ReadAudit(ctx, q); e == nil {
		t.Fatal("retention must invalidate snapshot")
	}
	q.Snapshot = "malformed"
	if _, e = repo.ReadAudit(ctx, q); e == nil {
		t.Fatal("invalid snapshot accepted")
	}
	q.Snapshot = ""
	q.Limit = 102
	if _, e = repo.ReadAudit(ctx, q); e != a.ErrInvalid {
		t.Fatal(e)
	}
	q.Limit = 1
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, e = repo.ReadAudit(cancelled, q); e != context.Canceled {
		t.Fatal(e)
	}
}
