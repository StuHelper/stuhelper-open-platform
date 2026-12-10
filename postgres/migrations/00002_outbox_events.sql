-- +goose Up
CREATE TABLE IF NOT EXISTS open_platform.outbox_events(
  seq bigint GENERATED ALWAYS AS IDENTITY UNIQUE NOT NULL,
  id uuid PRIMARY KEY DEFAULT pg_catalog.uuidv7(),
  topic text NOT NULL,
  aggregate_id text NOT NULL,
  revision bigint NOT NULL CHECK (revision > 0),
  payload jsonb NOT NULL,
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'delivering', 'delivered', 'dead_letter')),
  attempts integer NOT NULL DEFAULT 0,
  first_failed_at timestamptz,
  next_attempt_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  lease_owner text,
  lease_until timestamptz,
  sent_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS outbox_ready
  ON open_platform.outbox_events(next_attempt_at, seq)
  WHERE status IN ('pending', 'delivering');
CREATE INDEX IF NOT EXISTS outbox_aggregate_order
  ON open_platform.outbox_events(aggregate_id, seq)
  WHERE status IN ('pending', 'delivering', 'dead_letter');
CREATE INDEX IF NOT EXISTS open_platform_outbox_events_dead_letter
  ON open_platform.outbox_events(created_at, seq)
  WHERE status = 'dead_letter';
CREATE INDEX IF NOT EXISTS open_platform_outbox_events_delivered_sent_at
  ON open_platform.outbox_events(sent_at, seq)
  WHERE status = 'delivered' AND sent_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS open_platform.inbox_receipts(
  event_id uuid PRIMARY KEY,
  aggregate_key text NOT NULL,
  revision bigint NOT NULL CHECK (revision > 0),
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS open_platform.inbox_revisions(
  aggregate_key text PRIMARY KEY,
  revision bigint NOT NULL CHECK (revision > 0)
);

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION open_platform.prune_delivered_outbox(p_before timestamptz, p_limit integer)
RETURNS bigint
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
  WITH doomed AS (
    SELECT id
    FROM open_platform.outbox_events
    WHERE status = 'delivered'
      AND sent_at IS NOT NULL
      AND sent_at < p_before
    ORDER BY sent_at, seq
    LIMIT LEAST(GREATEST(p_limit, 0), 1000)
    FOR UPDATE SKIP LOCKED
  ),
  deleted AS (
    DELETE FROM open_platform.outbox_events e
    USING doomed
    WHERE e.id = doomed.id
    RETURNING 1
  )
  SELECT count(*)::bigint FROM deleted;
$$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION open_platform.prune_delivered_outbox(timestamptz, integer) FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA open_platform FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA open_platform FROM PUBLIC;
