package postgres

import (
	"context"
	"time"

	"github.com/StuHelper/stuhelper-open-platform/postgres/internal/db"
)

// RecordClosureCompletion receives the durable completion fact from the host.
func (r *Repository) RecordClosureCompletion(ctx context.Context, owner, id string, at time.Time) error {
	return db.New(r.Pool).MarkClosureCompleted(ctx, db.MarkClosureCompletedParams{
		Column1: owner,
		Column2: id,
		Column3: ts(at),
	})
}

func (r *Repository) PruneClosureMarkers(ctx context.Context, limit int) (int64, error) {
	return db.New(r.Pool).PruneClosureMarkers(ctx, int32(limit))
}

func (r *Repository) PruneDeliveredOutbox(ctx context.Context, before time.Time, limit int) (int64, error) {
	return db.New(r.Pool).PruneDeliveredOutbox(ctx, db.PruneDeliveredOutboxParams{
		Column1: ts(before),
		Column2: int32(limit),
	})
}
