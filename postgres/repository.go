package postgres

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"time"

	op "github.com/StuHelper/stuhelper-open-platform"
	"github.com/StuHelper/stuhelper-open-platform/postgres/internal/db"
	"github.com/StuHelper/stuhelper-platform/migrate"
	"github.com/StuHelper/stuhelper-platform/outbox"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

type Repository struct {
	Pool *pgxpool.Pool
}

type transaction struct {
	ctx context.Context
	tx  pgx.Tx
	q   *db.Queries
}

func ts(t time.Time) pgtype.Timestamptz {
	if t.IsZero() {
		return pgtype.Timestamptz{}
	}
	return pgtype.Timestamptz{Time: t.UTC(), Valid: true}
}

func tsPtr(t *time.Time) pgtype.Timestamptz {
	if t == nil || t.IsZero() {
		return pgtype.Timestamptz{}
	}
	return pgtype.Timestamptz{Time: t.UTC(), Valid: true}
}

func fromTSPtr(v pgtype.Timestamptz) *time.Time {
	if !v.Valid {
		return nil
	}
	t := v.Time.UTC()
	return &t
}

func safe(e error) error {
	if e == nil {
		return nil
	}
	if errors.Is(e, pgx.ErrNoRows) {
		return op.ErrNotFound
	}
	if errors.Is(e, context.Canceled) || errors.Is(e, context.DeadlineExceeded) {
		return e
	}
	var p *pgconn.PgError
	if errors.As(e, &p) && (p.Code == "23505" || p.Code == "40001" || p.Code == "40P01") {
		return op.ErrConflict
	}
	return op.ErrUnavailable
}

func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	return migrate.Up(ctx, pool, migrate.Options{
		Schema: "open_platform",
		FS:     migrationsFS,
		Dir:    "migrations",
	})
}

// OutboxQueue returns the shared platform outbox/inbox queue bound to open_platform.
func (r *Repository) OutboxQueue() (*outbox.Queue, error) {
	return outbox.New("open_platform")
}

func (r *Repository) Ready(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ok, e := db.New(r.Pool).CheckReady(ctx)
	if e != nil || !ok {
		return op.ErrUnavailable
	}
	return nil
}

func (r *Repository) CheckRuntime(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	unsafe, e := db.New(r.Pool).CheckRuntimeUnsafe(ctx)
	if e != nil || unsafe {
		return op.ErrUnavailable
	}
	return r.Ready(ctx)
}

func (r *Repository) Transaction(ctx context.Context, owner, app string, exclusiveApp bool, run func(op.Transaction) error) error {
	tx, e := r.Pool.BeginTx(ctx, pgx.TxOptions{})
	if e != nil {
		return safe(e)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	// All paths lock the grant owner before the application. Closure can fence an owner without locking every grant.
	if owner != "" {
		if e = q.AdvisoryLock(ctx, "open-platform-owner:"+owner); e != nil {
			return safe(e)
		}
	}
	if app != "" {
		if exclusiveApp {
			e = q.AdvisoryLock(ctx, "open-platform-app:"+app)
		} else {
			e = q.AdvisoryLockShared(ctx, "open-platform-app:"+app)
		}
		if e != nil {
			return safe(e)
		}
	}
	if e = run(&transaction{ctx: ctx, tx: tx, q: q}); e != nil {
		return e
	}
	return safe(tx.Commit(ctx))
}

func decodeBytes[T any](raw []byte) (T, error) {
	var out T
	if json.Unmarshal(raw, &out) != nil {
		return out, op.ErrUnavailable
	}
	return out, nil
}

func encodeBytes(v any) ([]byte, error) {
	b, e := json.Marshal(v)
	if e != nil {
		return nil, op.ErrUnavailable
	}
	return b, nil
}

func (t *transaction) Closed(owner string) (bool, error) {
	closed, e := t.q.IsOwnerClosed(t.ctx, owner)
	return closed, safe(e)
}

func (t *transaction) CloseOwner(owner, id string, at time.Time) error {
	e := t.q.UpsertClosedOwner(t.ctx, db.UpsertClosedOwnerParams{
		OwnerKey:  owner,
		ClosureID: id,
		ClosedAt:  ts(at),
	})
	if e != nil {
		return safe(e)
	}
	old, e := t.q.GetOwnerClosureID(t.ctx, owner)
	if e == nil && old != id {
		return op.WithReason(op.ErrConflict, "idempotency_conflict")
	}
	return safe(e)
}

func decodeAppFields(ownerKey, secretHash string, updatedAt pgtype.Timestamptz, reviewedBy string, reviewedAt pgtype.Timestamptz, document []byte, terminatedAt pgtype.Timestamptz) (op.AppRecord, error) {
	var out op.AppRecord
	out.Owner = ownerKey
	out.SecretHash = secretHash
	out.ReviewedBy = reviewedBy
	if json.Unmarshal(document, &out.View) != nil {
		return out, op.ErrUnavailable
	}
	if updatedAt.Valid {
		out.UpdatedAt = updatedAt.Time.UTC()
	}
	out.ReviewedAt = fromTSPtr(reviewedAt)
	out.TerminatedAt = fromTSPtr(terminatedAt)
	return out, nil
}

func (r *Repository) LocateApp(ctx context.Context, id string) (op.AppRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	row, e := db.New(r.Pool).GetApp(ctx, id)
	if e != nil {
		return op.AppRecord{}, safe(e)
	}
	return decodeAppFields(row.OwnerKey, row.SecretHash, row.UpdatedAt, row.ReviewedBy, row.ReviewedAt, row.Document, row.TerminatedAt)
}

func toAdminApp(a op.AppRecord, activeGrants int) op.AdminApplication {
	return op.AdminApplication{
		ID:                 a.View.ID,
		Owner:              a.Owner,
		Name:               a.View.Name,
		Purpose:            a.View.Purpose,
		RedirectURIs:       append([]string{}, a.View.RedirectURIs...),
		RequestedScopes:    append([]string{}, a.View.RequestedScopes...),
		ApprovedScopes:     append([]string{}, a.View.ApprovedScopes...),
		ClientType:         a.View.ClientType,
		State:              a.View.State,
		Revision:           a.View.Revision,
		CredentialRevision: a.View.CredentialRevision,
		Policy:             a.View.Policy,
		ActiveGrants:       activeGrants,
		ReviewedBy:         a.ReviewedBy,
		ReviewedAt:         a.ReviewedAt,
		CreatedAt:          a.View.CreatedAt,
		UpdatedAt:          a.UpdatedAt,
	}
}

func (t *transaction) App(id string) (op.AppRecord, error) {
	row, e := t.q.GetApp(t.ctx, id)
	if e != nil {
		return op.AppRecord{}, safe(e)
	}
	return decodeAppFields(row.OwnerKey, row.SecretHash, row.UpdatedAt, row.ReviewedBy, row.ReviewedAt, row.Document, row.TerminatedAt)
}

func (t *transaction) AppRevisionMeta(id, day string, now time.Time) (op.AppRevisionMeta, error) {
	row, e := t.q.GetAppRevisionMeta(t.ctx, db.GetAppRevisionMetaParams{ID: id, Day: day, ExpiresAt: ts(now)})
	if e != nil {
		return op.AppRevisionMeta{}, safe(e)
	}
	var updatedAt time.Time
	if row.UpdatedAt.Valid {
		updatedAt = row.UpdatedAt.Time.UTC()
	}
	return op.AppRevisionMeta{
		Owner:              row.OwnerKey,
		State:              row.State,
		Revision:           row.Revision,
		CredentialRevision: row.CredentialRevision,
		QuotaUsed:          int(row.QuotaUsed),
		ActiveGrants:       int(row.ActiveGrants),
		UpdatedAt:          updatedAt,
		ReviewedBy:         row.ReviewedBy,
		ReviewedAt:         fromTSPtr(row.ReviewedAt),
		ArchivedAt:         fromTSPtr(row.ArchivedAt),
	}, nil
}

func (t *transaction) Apps(owner string, admin bool, after string, limit int) ([]op.AppRecord, error) {
	rows, e := t.q.ListApps(t.ctx, db.ListAppsParams{
		OwnerKey: owner,
		Column2:  admin,
		ID:       after,
		Limit:    int32(limit),
	})
	if e != nil {
		return nil, safe(e)
	}
	out := make([]op.AppRecord, 0, len(rows))
	for _, row := range rows {
		a, e := decodeAppFields(row.OwnerKey, row.SecretHash, row.UpdatedAt, row.ReviewedBy, row.ReviewedAt, row.Document, row.TerminatedAt)
		if e != nil {
			return nil, e
		}
		out = append(out, a)
	}
	return out, nil
}

func (t *transaction) AdminApp(id string, now time.Time) (op.AdminApplication, error) {
	row, e := t.q.GetAdminApp(t.ctx, db.GetAdminAppParams{
		ID:        id,
		ExpiresAt: ts(now),
	})
	if e != nil {
		return op.AdminApplication{}, safe(e)
	}
	rec, e := decodeAppFields(row.OwnerKey, row.SecretHash, row.UpdatedAt, row.ReviewedBy, row.ReviewedAt, row.Document, pgtype.Timestamptz{})
	if e != nil {
		return op.AdminApplication{}, e
	}
	return toAdminApp(rec, int(row.ActiveGrants)), nil
}

func (t *transaction) AdminApps(state, owner string, now time.Time, cursor op.AppCursor, limit int) ([]op.AdminApplication, error) {
	rows, e := t.q.ListAdminApps(t.ctx, db.ListAdminAppsParams{
		Column1:   state,
		Column2:   owner,
		ExpiresAt: ts(now),
		Column4:   cursor.Set,
		UpdatedAt: ts(cursor.UpdatedAt),
		ID:        cursor.ID,
		Limit:     int32(limit),
	})
	if e != nil {
		return nil, safe(e)
	}
	out := make([]op.AdminApplication, 0, len(rows))
	for _, row := range rows {
		rec, e := decodeAppFields(row.OwnerKey, row.SecretHash, row.UpdatedAt, row.ReviewedBy, row.ReviewedAt, row.Document, pgtype.Timestamptz{})
		if e != nil {
			return nil, e
		}
		out = append(out, toAdminApp(rec, int(row.ActiveGrants)))
	}
	return out, nil
}

func (t *transaction) SaveApp(a op.AppRecord) error {
	if a.UpdatedAt.IsZero() {
		if !a.View.CreatedAt.IsZero() {
			a.UpdatedAt = a.View.CreatedAt.UTC().Truncate(time.Microsecond)
		} else {
			a.UpdatedAt = time.Now().UTC().Truncate(time.Microsecond)
		}
	}
	raw, e := encodeBytes(a.View)
	if e != nil {
		return e
	}
	updatedAt := a.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = a.View.CreatedAt
	}
	e = t.q.InsertInvalidRevisionIfActive(t.ctx, db.InsertInvalidRevisionIfActiveParams{
		ID:            a.View.ID,
		Column2:       a.View.Revision,
		Column3:       a.View.State,
		InvalidatedAt: ts(updatedAt),
	})
	if e != nil {
		return safe(e)
	}
	e = t.q.UpsertApp(t.ctx, db.UpsertAppParams{
		ID:           a.View.ID,
		OwnerKey:     a.Owner,
		State:        a.View.State,
		Revision:     a.View.Revision,
		SecretHash:   a.SecretHash,
		Document:     raw,
		UpdatedAt:    ts(updatedAt),
		TerminatedAt: tsPtr(a.TerminatedAt),
		ReviewedBy:   a.ReviewedBy,
		ReviewedAt:   tsPtr(a.ReviewedAt),
		ArchivedAt:   tsPtr(a.View.ArchivedAt),
	})
	return safe(e)
}

func (t *transaction) CountApps(owner string) (int, error) {
	n, e := t.q.CountAppsByOwner(t.ctx, owner)
	return int(n), safe(e)
}

func (t *transaction) SuspendOwnedApps(owner string, at time.Time) error {
	// Application creation is bounded at 100 per owner. Row locks serialize the epoch bump with administrator decisions.
	rows, e := t.Apps(owner, false, "", 101)
	if e != nil {
		return e
	}
	if len(rows) > 100 {
		return op.ErrUnavailable
	}
	for _, row := range rows {
		if e = t.q.AdvisoryLock(t.ctx, "open-platform-app:"+row.View.ID); e != nil {
			return safe(e)
		}
		a, e := t.App(row.View.ID)
		if e != nil {
			return e
		}
		tsAt := at.UTC()
		a.View.State = "suspended"
		a.View.Revision++
		a.View.Note = "owner_account_closed"
		a.UpdatedAt = tsAt
		a.TerminatedAt = &tsAt
		if e = t.SaveApp(a); e != nil {
			return e
		}
	}
	return nil
}

func (t *transaction) Consent(id string) (op.ConsentRecord, error) {
	raw, e := t.q.GetConsent(t.ctx, id)
	if e != nil {
		return op.ConsentRecord{}, safe(e)
	}
	return decodeBytes[op.ConsentRecord](raw)
}

func (t *transaction) SaveConsent(c op.ConsentRecord) error {
	raw, e := encodeBytes(c)
	if e != nil {
		return e
	}
	e = t.q.UpsertConsent(t.ctx, db.UpsertConsentParams{
		ID:        c.View.ID,
		OwnerKey:  c.Owner,
		AppID:     c.Input.ClientID,
		Column4:   c.CodeHash,
		Document:  raw,
		ExpiresAt: ts(c.View.ExpiresAt),
	})
	return safe(e)
}

func (r *Repository) LocateConsent(ctx context.Context, id string) (op.ConsentRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	raw, e := db.New(r.Pool).GetConsent(ctx, id)
	if e != nil {
		return op.ConsentRecord{}, safe(e)
	}
	return decodeBytes[op.ConsentRecord](raw)
}

func (r *Repository) LocateCode(ctx context.Context, h string) (op.ConsentRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	raw, e := db.New(r.Pool).GetConsentByCodeHash(ctx, pgtype.Text{String: h, Valid: true})
	if e != nil {
		return op.ConsentRecord{}, safe(e)
	}
	return decodeBytes[op.ConsentRecord](raw)
}

func decodeGrantFields(document []byte, grantedAt, updatedAt, lastReadAt pgtype.Timestamptz) (op.GrantRecord, error) {
	var out op.GrantRecord
	if json.Unmarshal(document, &out) != nil {
		return out, op.ErrUnavailable
	}
	if grantedAt.Valid {
		out.View.GrantedAt = grantedAt.Time.UTC()
	}
	if updatedAt.Valid {
		out.View.UpdatedAt = updatedAt.Time.UTC()
	}
	out.View.LastDataReadAt = fromTSPtr(lastReadAt)
	return out, nil
}

func (t *transaction) Grant(id string) (op.GrantRecord, error) {
	row, e := t.q.GetGrant(t.ctx, id)
	if e != nil {
		return op.GrantRecord{}, safe(e)
	}
	return decodeGrantFields(row.Document, row.GrantedAt, row.UpdatedAt, row.LastDataReadAt)
}

func (t *transaction) OwnerGrant(owner, app string) (op.GrantRecord, error) {
	row, e := t.q.GetOwnerGrant(t.ctx, db.GetOwnerGrantParams{
		OwnerKey: owner,
		AppID:    app,
	})
	if e != nil {
		return op.GrantRecord{}, safe(e)
	}
	return decodeGrantFields(row.Document, row.GrantedAt, row.UpdatedAt, row.LastDataReadAt)
}

func (r *Repository) LocateGrant(ctx context.Context, id string) (op.GrantRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	row, e := db.New(r.Pool).GetGrant(ctx, id)
	if e != nil {
		return op.GrantRecord{}, safe(e)
	}
	return decodeGrantFields(row.Document, row.GrantedAt, row.UpdatedAt, row.LastDataReadAt)
}

func (t *transaction) ListGrants(owner, state string, now time.Time, cursor op.GrantCursor, limit int) ([]op.GrantListEntry, error) {
	rows, e := t.q.ListGrants(t.ctx, db.ListGrantsParams{
		OwnerKey:  owner,
		ExpiresAt: ts(now),
		Column3:   state,
		Column4:   cursor.Set,
		Column5:   int32(cursor.Rank),
		UpdatedAt: ts(cursor.UpdatedAt),
		ID:        cursor.ID,
		Limit:     int32(limit),
	})
	if e != nil {
		return nil, safe(e)
	}
	out := make([]op.GrantListEntry, 0, len(rows))
	for _, row := range rows {
		rec, e := decodeGrantFields(row.Document, row.GrantedAt, row.UpdatedAt, row.LastDataReadAt)
		if e != nil {
			return nil, e
		}
		out = append(out, op.GrantListEntry{
			Record:             rec,
			AppState:           row.AppState,
			CurrentAppRevision: row.CurrentAppRevision,
			OwnerClosed:        row.OwnerClosed,
		})
	}
	return out, nil
}

func (t *transaction) SaveGrant(g op.GrantRecord) error {
	now := time.Now().UTC().Truncate(time.Microsecond)
	if g.View.GrantedAt.IsZero() {
		g.View.GrantedAt = now
	}
	if g.View.UpdatedAt.IsZero() {
		g.View.UpdatedAt = g.View.GrantedAt
	}
	raw, e := encodeBytes(g)
	if e != nil {
		return e
	}
	e = t.q.UpsertGrant(t.ctx, db.UpsertGrantParams{
		ID:           g.View.ID,
		AppID:        g.View.AppID,
		OwnerKey:     g.Owner,
		AppRevision:  g.AppRevision,
		State:        g.View.State,
		ExpiresAt:    ts(g.View.ExpiresAt),
		GrantedAt:    ts(g.View.GrantedAt),
		UpdatedAt:    ts(g.View.UpdatedAt),
		Document:     raw,
		TerminatedAt: tsPtr(g.TerminatedAt),
	})
	return safe(e)
}

func (t *transaction) TouchGrantRead(id string, at time.Time) error {
	e := t.q.TouchGrantRead(t.ctx, db.TouchGrantReadParams{
		ID:             id,
		LastDataReadAt: ts(at),
	})
	return safe(e)
}

func (t *transaction) Token(h string) (op.TokenRecord, error) {
	raw, e := t.q.GetToken(t.ctx, h)
	if e != nil {
		return op.TokenRecord{}, safe(e)
	}
	return decodeBytes[op.TokenRecord](raw)
}

func (t *transaction) SaveToken(v op.TokenRecord) error {
	raw, e := encodeBytes(v)
	if e != nil {
		return e
	}
	e = t.q.InsertToken(t.ctx, db.InsertTokenParams{
		Hash:      v.Hash,
		GrantID:   v.GrantID,
		Document:  raw,
		ExpiresAt: ts(v.ExpiresAt),
	})
	return safe(e)
}

func (r *Repository) LocateToken(ctx context.Context, h string) (op.TokenRecord, op.GrantRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	raw, e := db.New(r.Pool).GetToken(ctx, h)
	if e != nil {
		return op.TokenRecord{}, op.GrantRecord{}, safe(e)
	}
	v, e := decodeBytes[op.TokenRecord](raw)
	if e != nil {
		return v, op.GrantRecord{}, e
	}
	g, e := r.LocateGrant(ctx, v.GrantID)
	return v, g, e
}

func (t *transaction) Quota(app, day string, limit int) (int, error) {
	n, e := t.q.IncrementQuota(t.ctx, db.IncrementQuotaParams{
		AppID: app,
		Day:   day,
		Used:  int32(limit),
	})
	if errors.Is(e, pgx.ErrNoRows) {
		return limit, op.WithReason(op.ErrQuota, "daily_quota_exceeded")
	}
	return int(n), safe(e)
}

func (t *transaction) QuotaUsed(app, day string) (int, error) {
	n, e := t.q.GetQuotaUsed(t.ctx, db.GetQuotaUsedParams{
		AppID: app,
		Day:   day,
	})
	return int(n), safe(e)
}

func (t *transaction) LockAppAck(app string) error {
	return safe(t.q.AdvisoryLock(t.ctx, "open-platform-app-ack:"+app))
}

func (t *transaction) Notice(id string) (op.Notice, error) {
	raw, e := t.q.GetNotice(t.ctx, id)
	if e != nil {
		return op.Notice{}, safe(e)
	}
	return decodeBytes[op.Notice](raw)
}

func (t *transaction) Notices(app string, pendingAck bool, after string, limit int) ([]op.Notice, error) {
	rows, e := t.q.ListNotices(t.ctx, db.ListNoticesParams{
		AppID:   app,
		Column2: after,
		Column3: pendingAck,
		Limit:   int32(limit),
	})
	if e != nil {
		return nil, safe(e)
	}
	out := make([]op.Notice, 0, len(rows))
	for _, raw := range rows {
		v, e := decodeBytes[op.Notice](raw)
		if e != nil {
			return nil, e
		}
		out = append(out, v)
	}
	return out, nil
}

func (t *transaction) OverdueNoticeApps(cutoff time.Time, cursor op.OverdueCursor, limit int) ([]op.OverdueNoticeApplication, error) {
	rows, e := t.q.ListOverdueNoticeApps(t.ctx, db.ListOverdueNoticeAppsParams{
		CreatedAt:   ts(cutoff),
		Column2:     cursor.Set,
		CreatedAt_2: ts(cursor.OldestNoticeAt),
		AppID:       cursor.AppID,
		Limit:       int32(limit),
	})
	if e != nil {
		return nil, safe(e)
	}
	out := make([]op.OverdueNoticeApplication, 0, len(rows))
	for _, row := range rows {
		v := op.OverdueNoticeApplication{
			AppID:          row.AppID,
			AppName:        row.AppName,
			Owner:          row.OwnerKey,
			State:          row.State,
			OverdueNotices: int(row.OverdueNotices),
		}
		if row.OldestNoticeAt.Valid {
			v.OldestNoticeAt = row.OldestNoticeAt.Time.UTC()
		}
		out = append(out, v)
	}
	return out, nil
}

func (t *transaction) MarkNoticesSeen(ids []string, seenAt time.Time) error {
	if len(ids) == 0 {
		return nil
	}
	e := t.q.MarkNoticesSeen(t.ctx, db.MarkNoticesSeenParams{
		Column1: ids,
		Column2: ts(seenAt),
	})
	return safe(e)
}

func (t *transaction) SaveNotice(n op.Notice) error {
	raw, e := encodeBytes(n)
	if e != nil {
		return e
	}
	e = t.q.UpsertNotice(t.ctx, db.UpsertNoticeParams{
		ID:        n.ID,
		AppID:     n.AppID,
		Document:  raw,
		CreatedAt: ts(n.CreatedAt),
	})
	return safe(e)
}

func (t *transaction) Replay(actor, key string) (string, json.RawMessage, error) {
	row, e := t.q.GetReplay(t.ctx, db.GetReplayParams{
		Actor: actor,
		Key:   key,
	})
	return row.Digest, row.Result, safe(e)
}

func (t *transaction) SaveReplay(actor, key, digest string, result json.RawMessage, at time.Time) error {
	e := t.q.InsertReplay(t.ctx, db.InsertReplayParams{
		Actor:     actor,
		Key:       key,
		Digest:    digest,
		Result:    result,
		CreatedAt: ts(at),
	})
	return safe(e)
}

func (t *transaction) Event(actor, kind, object, key, reason string, at time.Time) error {
	e := t.q.InsertEvent(t.ctx, db.InsertEventParams{
		Actor:     actor,
		Kind:      kind,
		ObjectID:  object,
		Operation: key,
		Reason:    reason,
		CreatedAt: ts(at),
	})
	return safe(e)
}

func (r *Repository) WorkCandidates(ctx context.Context, now time.Time, limit int) ([]op.GrantRecord, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, e := db.New(r.Pool).ListWorkCandidates(ctx, db.ListWorkCandidatesParams{
		ExpiresAt: ts(now),
		Limit:     int32(limit),
	})
	if e != nil {
		return nil, safe(e)
	}
	out := make([]op.GrantRecord, 0, len(rows))
	for _, row := range rows {
		v, e := decodeGrantFields(row.Document, row.GrantedAt, row.UpdatedAt, row.LastDataReadAt)
		if e != nil {
			return nil, e
		}
		out = append(out, v)
	}
	return out, nil
}

func (t *transaction) PendingConsents(owner string, now time.Time) (int, error) {
	n, e := t.q.CountPendingConsents(t.ctx, db.CountPendingConsentsParams{
		OwnerKey:  owner,
		ExpiresAt: ts(now),
	})
	return int(n), safe(e)
}
