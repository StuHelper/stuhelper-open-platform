package postgres

import (
	"context"
	"time"

	op "github.com/StuHelper/stuhelper-open-platform"
	"github.com/StuHelper/stuhelper-open-platform/postgres/internal/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func (t *transaction) RevokeCodeTokens(consent, grant string) error {
	// Historical tokens lacking a code binding are revoked conservatively by grant.
	err := t.q.RevokeCodeTokens(t.ctx, db.RevokeCodeTokensParams{
		Column1: consent,
		GrantID: grant,
	})
	return safe(err)
}

func (r *Repository) Cleanup(ctx context.Context, now time.Time, limit int) (int, error) {
	tx, err := r.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return 0, safe(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	lim := int32(limit)
	dayAgo := ts(now.Add(-24 * time.Hour))
	nowTS := ts(now)
	yearAgo := ts(now.AddDate(-1, 0, 0))

	total := int64(0)
	steps := []func() (int64, error){
		func() (int64, error) {
			return q.DeleteExpiredRequests(ctx, db.DeleteExpiredRequestsParams{CreatedAt: dayAgo, Limit: lim})
		},
		func() (int64, error) {
			return q.DeleteExpiredTokens(ctx, db.DeleteExpiredTokensParams{ExpiresAt: nowTS, Limit: lim})
		},
		func() (int64, error) {
			return q.DeleteExpiredConsents(ctx, db.DeleteExpiredConsentsParams{ExpiresAt: dayAgo, Limit: lim})
		},
		func() (int64, error) {
			return q.DeleteExpiredEvents(ctx, db.DeleteExpiredEventsParams{CreatedAt: yearAgo, Limit: lim})
		},
		func() (int64, error) {
			return q.DeleteExpiredNotices(ctx, db.DeleteExpiredNoticesParams{CreatedAt: yearAgo, Limit: lim})
		},
		func() (int64, error) {
			return q.DeleteExpiredQuotas(ctx, db.DeleteExpiredQuotasParams{Column1: dayAgo, Limit: lim})
		},
		func() (int64, error) {
			return q.DeleteArchivedGrants(ctx, db.DeleteArchivedGrantsParams{ArchivedAt: yearAgo, Limit: lim})
		},
		func() (int64, error) {
			return q.DeleteArchivedApps(ctx, db.DeleteArchivedAppsParams{ArchivedAt: yearAgo, Limit: lim})
		},
		func() (int64, error) {
			return q.PruneDeliveredOutbox(ctx, db.PruneDeliveredOutboxParams{Column1: ts(now.Add(-90 * 24 * time.Hour)), Column2: lim})
		},
	}
	for _, step := range steps {
		n, e := step()
		if e != nil {
			return 0, safe(e)
		}
		total += n
	}
	if err = tx.Commit(ctx); err != nil {
		return 0, safe(err)
	}
	return int(total), nil
}

func buildCategoryBacklog(now time.Time, oldest pgtype.Timestamptz) op.CategoryBacklog {
	if !oldest.Valid {
		return op.CategoryBacklog{}
	}
	due := oldest.Time.UTC()
	lag := int64(now.Sub(due) / time.Second)
	if lag < 0 {
		lag = 0
	}
	return op.CategoryBacklog{HasBacklog: true, OldestExpiredAt: &due, LagSeconds: lag}
}

// Go's yearly cutoff normalizes an invalid February 29 to March 1.
func annualRetentionDue(created pgtype.Timestamptz) pgtype.Timestamptz {
	if !created.Valid {
		return created
	}
	t := created.Time.UTC()
	due := t.AddDate(1, 0, 0)
	if t.Month() == time.February && t.Day() == 29 {
		due = time.Date(due.Year(), time.March, 1, 0, 0, 0, 0, time.UTC)
	} else if t.Month() == time.March && t.Day() == 1 && due.AddDate(0, 0, -1).Day() == 29 {
		due = due.AddDate(0, 0, -1)
	}
	return pgtype.Timestamptz{Time: due, Valid: true}
}

func (r *Repository) Backlog(ctx context.Context, now time.Time) (op.BacklogSummary, error) {
	now = now.UTC()
	out := op.BacklogSummary{ObservedAt: now}
	tx, err := r.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return out, safe(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	row, err := db.New(tx).GetBacklogSummary(ctx, db.GetBacklogSummaryParams{
		ExpiresAt:   ts(now),
		CreatedAt:   ts(now.Add(-24 * time.Hour)),
		CreatedAt_2: ts(now.AddDate(-1, 0, 0)),
	})
	if err != nil {
		return out, safe(err)
	}
	if err = tx.Commit(ctx); err != nil {
		return out, safe(err)
	}

	out.PendingNotices = buildCategoryBacklog(now, row.GrantDue)
	out.ExpiredRequests = buildCategoryBacklog(now, row.ReqDue)
	out.ExpiredTokens = buildCategoryBacklog(now, row.TokDue)
	out.ExpiredConsents = buildCategoryBacklog(now, row.ConDue)
	out.ExpiredEvents = buildCategoryBacklog(now, annualRetentionDue(row.EvtDue))
	out.ExpiredNotices = buildCategoryBacklog(now, annualRetentionDue(row.NotDue))
	out.ExpiredQuotas = buildCategoryBacklog(now, row.QuoDue)
	out.ArchivedGrants = buildCategoryBacklog(now, annualRetentionDue(row.ArchivedGrants))
	out.ArchivedApps = buildCategoryBacklog(now, annualRetentionDue(row.ArchivedApps))

	for _, c := range []op.CategoryBacklog{
		out.ArchivedGrants,
		out.ArchivedApps,
		out.PendingNotices,
		out.ExpiredRequests,
		out.ExpiredTokens,
		out.ExpiredConsents,
		out.ExpiredEvents,
		out.ExpiredNotices,
		out.ExpiredQuotas,
	} {
		if c.HasBacklog {
			out.HasBacklog = true
		}
		if c.LagSeconds > out.MaxLagSeconds {
			out.MaxLagSeconds = c.LagSeconds
		}
		if c.OldestExpiredAt != nil && (out.OldestExpiredAt == nil || c.OldestExpiredAt.Before(*out.OldestExpiredAt)) {
			due := *c.OldestExpiredAt
			out.OldestExpiredAt = &due
		}
	}
	return out, nil
}
