package postgres

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	a "github.com/StuHelper/stuhelper-open-platform/auditquery"
	"github.com/StuHelper/stuhelper-open-platform/postgres/internal/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

var _ a.Reader = (*Repository)(nil)

func auditText(v string, n int) bool {
	return len(v) <= n && utf8.ValidString(v) && !strings.ContainsFunc(v, unicode.IsControl)
}

func parseCanonicalUint(s string) (uint64, bool) {
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil || strconv.FormatUint(v, 10) != s {
		return 0, false
	}
	return v, true
}

func validAuditSnapshot(v string) bool {
	if !auditText(v, 256) {
		return false
	}
	epochStr, snapStr, ok := strings.Cut(v, "|")
	if !ok {
		return false
	}
	if _, ok = parseCanonicalUint(epochStr); !ok {
		return false
	}
	parts := strings.Split(snapStr, ":")
	if len(parts) != 3 {
		return false
	}
	xmin, ok1 := parseCanonicalUint(parts[0])
	xmax, ok2 := parseCanonicalUint(parts[1])
	if !ok1 || !ok2 || xmin < 1 || xmin > xmax {
		return false
	}
	if parts[2] == "" {
		return true
	}
	var prev uint64
	for i, item := range strings.Split(parts[2], ",") {
		xip, ok := parseCanonicalUint(item)
		if !ok || xip < xmin || xip >= xmax || (i > 0 && xip <= prev) {
			return false
		}
		prev = xip
	}
	return true
}

// ReadAudit reads only explicitly projected fields inside a repeatable-read
// transaction. Visibility excludes late commits; epoch invalidates changed data.
func (r *Repository) ReadAudit(ctx context.Context, q a.Request) (out a.Batch, err error) {
	out.Records = []a.Record{}
	if q.Limit < 1 || q.Limit > 101 || len(q.Scopes) > 1000 || q.Until.IsZero() || (!q.From.IsZero() && !q.From.Before(q.Until)) || (q.Snapshot != "" && !validAuditSnapshot(q.Snapshot)) {
		return out, a.ErrInvalid
	}
	for _, v := range []string{q.Actor, q.Target} {
		if !auditText(v, 2048) {
			return out, a.ErrInvalid
		}
	}
	if !auditText(q.Action, 128) {
		return out, a.ErrInvalid
	}
	for _, s := range q.Scopes {
		for _, v := range []string{s.School, s.Group, s.Module} {
			if v == "" || !auditText(v, 256) {
				return out, a.ErrInvalid
			}
		}
	}
	if q.Before != nil && (q.Before.Time.IsZero() || q.Before.ID == "" || !auditText(q.Before.ID, 256) || q.Before.Source == "" || !auditText(q.Before.Source, 64)) {
		return out, a.ErrInvalid
	}
	callCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	defer func() {
		if err != nil && err != a.ErrInvalid {
			if ctx.Err() != nil {
				err = ctx.Err()
			} else if callCtx.Err() != nil {
				err = callCtx.Err()
			} else {
				err = a.ErrUnavailable
			}
		}
	}()
	tx, err := r.Pool.BeginTx(callCtx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return out, err
	}
	defer func() { _ = tx.Rollback(callCtx) }()
	queries := db.New(tx)
	epoch, err := queries.GetAuditRetentionRevision(callCtx)
	if err != nil {
		return out, err
	}
	var visibility string
	if q.Snapshot == "" {
		visibility, err = queries.GetCurrentSnapshot(callCtx)
		if err != nil {
			return out, err
		}
	} else {
		previous, token, ok := strings.Cut(q.Snapshot, "|")
		if !ok || previous != strconv.FormatInt(epoch, 10) {
			return out, a.ErrUnavailable
		}
		visibility = token
	}
	out.Snapshot = strconv.FormatInt(epoch, 10) + "|" + visibility
	if len(out.Snapshot) > 256 {
		return out, a.ErrUnavailable
	}
	scopes, _ := json.Marshal(append([]a.Scope{}, q.Scopes...))
	var fromTS, beforeTS pgtype.Timestamptz
	if !q.From.IsZero() {
		fromTS = ts(q.From)
	}
	source, id := "", ""
	if q.Before != nil {
		beforeTS = ts(q.Before.Time)
		source = q.Before.Source
		id = q.Before.ID
	}
	rows, err := queries.ListAuditEvents(callCtx, db.ListAuditEventsParams{
		Column1:   visibility,
		Column2:   scopes,
		Column3:   q.Actor,
		Column4:   q.Target,
		Column5:   q.Action,
		Column6:   fromTS,
		AuditTime: ts(q.Until),
		Column8:   beforeTS,
		Column9:   source,
		Column10:  id,
		Limit:     int32(q.Limit),
	})
	if err != nil {
		return out, err
	}
	for _, row := range rows {
		v := a.Record{
			ID:     row.ID,
			Source: "open-platform",
			Actor:  row.AuditActor,
			Target: row.AuditTarget,
			Action: row.AuditAction,
			Scope: a.Scope{
				School: row.AuditSchool,
				Group:  row.AuditGroup,
				Module: "open-platform",
			},
			Reason:    row.Reason,
			Result:    row.Result,
			CreatedAt: row.AuditTime.Time.UTC(),
		}
		// Invalid or oversized free-text reasons are omitted from the public summary.
		if !auditText(v.Reason, 512) {
			v.Reason = ""
		}
		out.Records = append(out.Records, v)
	}
	err = tx.Commit(callCtx)
	return out, err
}
