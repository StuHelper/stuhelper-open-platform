-- name: CheckReady :one
SELECT (
  to_regclass('open_platform.apps') IS NOT NULL
  AND to_regclass('open_platform.notices') IS NOT NULL
  AND to_regclass('open_platform.outbox_events') IS NOT NULL
)::boolean AS ready;

-- name: CheckRuntimeUnsafe :one
SELECT (
  rolsuper OR rolcreatedb OR rolcreaterole OR rolbypassrls
  OR has_schema_privilege(current_user, 'open_platform', 'CREATE')
  OR has_table_privilege(current_user, 'open_platform.events', 'UPDATE')
  OR has_table_privilege(current_user, 'open_platform.requests', 'UPDATE')
  OR has_table_privilege(current_user, 'open_platform.tokens', 'UPDATE')
  OR has_table_privilege(current_user, 'open_platform.outbox_events', 'DELETE,TRUNCATE')
  OR has_table_privilege(current_user, 'open_platform.inbox_receipts', 'UPDATE,DELETE,TRUNCATE')
  OR has_table_privilege(current_user, 'open_platform.inbox_revisions', 'DELETE,TRUNCATE')
  OR NOT has_function_privilege(current_user, 'open_platform.prune_delivered_outbox(timestamptz, integer)', 'EXECUTE')
)::boolean AS unsafe
FROM pg_catalog.pg_roles
WHERE rolname = current_user;

-- name: AdvisoryLock :exec
SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0));

-- name: AdvisoryLockShared :exec
SELECT pg_advisory_xact_lock_shared(hashtextextended($1::text, 0));

-- name: IsOwnerClosed :one
SELECT COALESCE((SELECT closed FROM open_platform.owners WHERE owner_key = $1), false)::boolean AS closed;

-- name: UpsertClosedOwner :exec
INSERT INTO open_platform.owners(owner_key, closed, closure_id, closed_at)
VALUES($1, true, $2, $3)
ON CONFLICT(owner_key) DO UPDATE SET closed = true
WHERE open_platform.owners.closure_id = EXCLUDED.closure_id;

-- name: GetOwnerClosureID :one
SELECT closure_id FROM open_platform.owners WHERE owner_key = $1;

-- name: GetApp :one
SELECT owner_key, secret_hash, updated_at, reviewed_by, reviewed_at, document, terminated_at
FROM open_platform.apps
WHERE id = $1;

-- name: GetAppRevisionMeta :one
SELECT a.owner_key, a.state, a.revision, a.updated_at, a.reviewed_by, a.reviewed_at, a.archived_at,
  COALESCE((a.document->>'credential_revision')::bigint, 0)::bigint AS credential_revision,
  COALESCE((SELECT q.used FROM open_platform.quotas q WHERE q.app_id = a.id AND q.day = $2), 0)::integer AS quota_used,
  (CASE WHEN a.state = 'active' AND NOT COALESCE(d.closed, false) THEN (
    SELECT count(*) FROM open_platform.grants g
    LEFT JOIN open_platform.owners u ON u.owner_key = g.owner_key
    WHERE g.app_id = a.id AND g.state = 'active' AND g.app_revision = a.revision AND g.expires_at > $3 AND NOT COALESCE(u.closed, false)
  ) ELSE 0 END)::bigint AS active_grants
FROM open_platform.apps a
LEFT JOIN open_platform.owners d ON d.owner_key = a.owner_key
WHERE a.id = $1;

-- name: ListApps :many
SELECT owner_key, secret_hash, updated_at, reviewed_by, reviewed_at, document, terminated_at
FROM open_platform.apps
WHERE ($2::boolean OR owner_key = $1) AND id > $3
ORDER BY id
LIMIT $4;

-- name: GetAdminApp :one
SELECT a.owner_key, a.secret_hash, a.updated_at, a.reviewed_by, a.reviewed_at, a.document,
  (CASE WHEN a.state = 'active' AND NOT COALESCE(d.closed, false) THEN (
    SELECT count(*) FROM open_platform.grants g
    LEFT JOIN open_platform.owners u ON u.owner_key = g.owner_key
    WHERE g.app_id = a.id AND g.state = 'active' AND g.app_revision = a.revision AND g.expires_at > $2 AND NOT COALESCE(u.closed, false)
  ) ELSE 0 END)::bigint AS active_grants
FROM open_platform.apps a
LEFT JOIN open_platform.owners d ON d.owner_key = a.owner_key
WHERE a.id = $1;

-- name: ListAdminApps :many
SELECT a.owner_key, a.secret_hash, a.updated_at, a.reviewed_by, a.reviewed_at, a.document,
  (CASE WHEN a.state = 'active' AND NOT COALESCE(d.closed, false) THEN (
    SELECT count(*) FROM open_platform.grants g
    LEFT JOIN open_platform.owners u ON u.owner_key = g.owner_key
    WHERE g.app_id = a.id AND g.state = 'active' AND g.app_revision = a.revision AND g.expires_at > $3 AND NOT COALESCE(u.closed, false)
  ) ELSE 0 END)::bigint AS active_grants
FROM open_platform.apps a
LEFT JOIN open_platform.owners d ON d.owner_key = a.owner_key
WHERE ($1::text = '' OR a.state = $1)
  AND ($2::text = '' OR a.owner_key = $2)
  AND (NOT $4::boolean OR a.updated_at < $5 OR (a.updated_at = $5 AND a.id < $6))
ORDER BY a.updated_at DESC, a.id DESC
LIMIT $7;

-- name: InsertInvalidRevisionIfActive :exec
INSERT INTO open_platform.invalid_revisions(app_id, revision, invalidated_at)
SELECT a.id, a.revision, $4
FROM open_platform.apps a
WHERE a.id = $1
  AND (a.revision, a.state) IS DISTINCT FROM ($2::bigint, $3::text)
  AND EXISTS (
    SELECT 1 FROM open_platform.grants g
    WHERE g.app_id = a.id AND g.app_revision = a.revision AND g.state = 'active'
  )
ON CONFLICT DO NOTHING;

-- name: UpsertApp :exec
INSERT INTO open_platform.apps(id, owner_key, state, revision, secret_hash, document, updated_at, terminated_at, reviewed_by, reviewed_at, archived_at)
VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
ON CONFLICT(id) DO UPDATE SET
  revision_work_pending = open_platform.apps.revision_work_pending OR (
    (open_platform.apps.revision, open_platform.apps.state) IS DISTINCT FROM (EXCLUDED.revision, EXCLUDED.state)
    AND EXISTS (SELECT 1 FROM open_platform.grants g WHERE g.app_id = EXCLUDED.id AND g.state = 'active')
  ),
  state = EXCLUDED.state,
  revision = EXCLUDED.revision,
  secret_hash = EXCLUDED.secret_hash,
  document = EXCLUDED.document,
  updated_at = EXCLUDED.updated_at,
  terminated_at = EXCLUDED.terminated_at,
  reviewed_by = EXCLUDED.reviewed_by,
  reviewed_at = EXCLUDED.reviewed_at,
  archived_at = EXCLUDED.archived_at;

-- name: CountAppsByOwner :one
SELECT count(*)::bigint FROM open_platform.apps WHERE owner_key = $1;

-- name: GetConsent :one
SELECT document FROM open_platform.consents WHERE id = $1;

-- name: GetConsentByCodeHash :one
SELECT document FROM open_platform.consents WHERE code_hash = $1;

-- name: UpsertConsent :exec
INSERT INTO open_platform.consents(id, owner_key, app_id, code_hash, document, expires_at)
VALUES($1, $2, $3, NULLIF($4::text, ''), $5, $6)
ON CONFLICT(id) DO UPDATE SET
  code_hash = EXCLUDED.code_hash,
  document = EXCLUDED.document,
  expires_at = EXCLUDED.expires_at;

-- name: GetGrant :one
SELECT document, granted_at, updated_at, last_data_read_at
FROM open_platform.grants
WHERE id = $1;

-- name: GetOwnerGrant :one
SELECT document, granted_at, updated_at, last_data_read_at
FROM open_platform.grants
WHERE owner_key = $1 AND app_id = $2;

-- name: ListGrants :many
SELECT
  g.document,
  g.granted_at,
  g.updated_at,
  g.last_data_read_at,
  a.state AS app_state,
  a.revision AS current_app_revision,
  (COALESCE(u.closed, false) OR COALESCE(d.closed, false))::boolean AS owner_closed
FROM open_platform.grants g
JOIN open_platform.apps a ON a.id = g.app_id
LEFT JOIN open_platform.owners u ON u.owner_key = g.owner_key
LEFT JOIN open_platform.owners d ON d.owner_key = a.owner_key
WHERE g.owner_key = $1
  AND (
    $3::text = ''
    OR ($3 = 'active' AND (g.state = 'active' AND g.expires_at > $2 AND a.state = 'active' AND g.app_revision = a.revision AND NOT COALESCE(u.closed, false) AND NOT COALESCE(d.closed, false)))
    OR ($3 = 'revoked' AND NOT (g.state = 'active' AND g.expires_at > $2 AND a.state = 'active' AND g.app_revision = a.revision AND NOT COALESCE(u.closed, false) AND NOT COALESCE(d.closed, false)))
  )
  AND (
    NOT $4::boolean
    OR (CASE WHEN g.state = 'active' AND g.expires_at > $2 AND a.state = 'active' AND g.app_revision = a.revision AND NOT COALESCE(u.closed, false) AND NOT COALESCE(d.closed, false) THEN 0 ELSE 1 END) > $5::integer
    OR ((CASE WHEN g.state = 'active' AND g.expires_at > $2 AND a.state = 'active' AND g.app_revision = a.revision AND NOT COALESCE(u.closed, false) AND NOT COALESCE(d.closed, false) THEN 0 ELSE 1 END) = $5::integer AND g.updated_at < $6)
    OR ((CASE WHEN g.state = 'active' AND g.expires_at > $2 AND a.state = 'active' AND g.app_revision = a.revision AND NOT COALESCE(u.closed, false) AND NOT COALESCE(d.closed, false) THEN 0 ELSE 1 END) = $5::integer AND g.updated_at = $6 AND g.id < $7)
  )
ORDER BY
  (CASE WHEN g.state = 'active' AND g.expires_at > $2 AND a.state = 'active' AND g.app_revision = a.revision AND NOT COALESCE(u.closed, false) AND NOT COALESCE(d.closed, false) THEN 0 ELSE 1 END) ASC,
  g.updated_at DESC,
  g.id DESC
LIMIT $8;

-- name: UpsertGrant :exec
INSERT INTO open_platform.grants(id, app_id, owner_key, app_revision, state, expires_at, granted_at, updated_at, document, terminated_at)
VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
ON CONFLICT(id) DO UPDATE SET
  app_revision = EXCLUDED.app_revision,
  state = EXCLUDED.state,
  expires_at = EXCLUDED.expires_at,
  updated_at = EXCLUDED.updated_at,
  document = EXCLUDED.document,
  terminated_at = EXCLUDED.terminated_at;

-- name: TouchGrantRead :exec
UPDATE open_platform.grants
SET last_data_read_at = $2
WHERE id = $1
  AND (last_data_read_at IS NULL OR last_data_read_at <= $2::timestamptz - interval '1 minute');

-- name: GetToken :one
SELECT document FROM open_platform.tokens WHERE hash = $1;

-- name: InsertToken :exec
INSERT INTO open_platform.tokens(hash, grant_id, document, expires_at)
VALUES($1, $2, $3, $4);

-- name: IncrementQuota :one
INSERT INTO open_platform.quotas(app_id, day, used)
VALUES($1, $2, 1)
ON CONFLICT(app_id, day) DO UPDATE SET used = open_platform.quotas.used + 1
WHERE open_platform.quotas.used < $3
RETURNING used;

-- name: GetQuotaUsed :one
SELECT COALESCE((SELECT used FROM open_platform.quotas WHERE app_id = $1 AND day = $2), 0)::integer AS used;

-- name: GetNotice :one
SELECT jsonb_set(document, '{sequence}', to_jsonb(position))::jsonb AS document
FROM open_platform.notices
WHERE id = $1;

-- name: ListNotices :many
SELECT jsonb_set(document, '{sequence}', to_jsonb(position))::jsonb AS document
FROM open_platform.notices
WHERE app_id = $1
  AND position > COALESCE(NULLIF($2::text, '')::bigint, 0)
  AND (NOT $3::boolean OR COALESCE(document->>'acknowledgement', '') NOT IN ('deleted', 'retention_exception'))
ORDER BY position
LIMIT $4;

-- name: ListOverdueNoticeApps :many
SELECT
  n.app_id,
  COALESCE(a.document->>'name', '')::text AS app_name,
  a.owner_key,
  a.state,
  count(*)::integer AS overdue_notices,
  min(n.created_at)::timestamptz AS oldest_notice_at
FROM open_platform.notices n
JOIN open_platform.apps a ON a.id = n.app_id
WHERE COALESCE(n.document->>'acknowledgement', '') NOT IN ('deleted', 'retention_exception')
  AND n.created_at <= $1
GROUP BY n.app_id, a.document->>'name', a.owner_key, a.state
HAVING NOT $2::boolean OR min(n.created_at) > $3 OR (min(n.created_at) = $3 AND n.app_id > $4)
ORDER BY min(n.created_at) ASC, n.app_id ASC
LIMIT $5;

-- name: MarkNoticesSeen :exec
UPDATE open_platform.notices
SET document = jsonb_set(document, '{seen_at}', to_jsonb($2::timestamptz))
WHERE id = ANY($1::text[]) AND document->'seen_at' IS NULL;

-- name: UpsertNotice :exec
INSERT INTO open_platform.notices(id, app_id, document, created_at)
VALUES($1, $2, $3, $4)
ON CONFLICT(id) DO UPDATE SET document = EXCLUDED.document;

-- name: GetReplay :one
SELECT digest, result FROM open_platform.requests WHERE actor = $1 AND key = $2;

-- name: InsertReplay :exec
INSERT INTO open_platform.requests(actor, key, digest, result, created_at)
VALUES($1, $2, $3, $4, $5);

-- name: InsertEvent :exec
INSERT INTO open_platform.events(actor, kind, object_id, operation, reason, result, created_at)
VALUES($1, $2, $3, $4, $5, 'success', $6);

-- name: ListWorkCandidates :many
WITH pending AS MATERIALIZED (
  SELECT id, revision, state FROM open_platform.apps WHERE revision_work_pending ORDER BY id LIMIT $2
), invalid AS MATERIALIZED (
  SELECT a.id AS app_id, stale.id FROM pending a CROSS JOIN LATERAL (
    (SELECT id FROM open_platform.grants WHERE app_id = a.id AND state = 'active' AND a.state <> 'active' ORDER BY app_revision, id LIMIT $2)
    UNION ALL
    (SELECT id FROM open_platform.grants WHERE app_id = a.id AND state = 'active' AND a.state = 'active' AND app_revision < a.revision ORDER BY app_revision, id LIMIT $2)
    UNION ALL
    (SELECT id FROM open_platform.grants WHERE app_id = a.id AND state = 'active' AND a.state = 'active' AND app_revision > a.revision ORDER BY app_revision DESC, id LIMIT $2)
  ) stale
), drained AS (
  UPDATE open_platform.apps a SET revision_work_pending = false FROM pending p
  WHERE a.id = p.id AND a.revision = p.revision AND a.state = p.state
    AND NOT EXISTS (SELECT 1 FROM invalid i WHERE i.app_id = p.id)
), cleared_revisions AS (
  DELETE FROM open_platform.invalid_revisions WHERE (app_id, revision) IN (
    SELECT i.app_id, i.revision FROM open_platform.invalid_revisions i
    WHERE NOT EXISTS (SELECT 1 FROM open_platform.grants g WHERE g.state = 'active' AND g.app_id = i.app_id AND g.app_revision = i.revision)
    LIMIT $2)
), candidates AS (
  (SELECT g.id FROM open_platform.grants g WHERE g.state = 'active' AND g.expires_at <= $1 ORDER BY g.expires_at, g.id LIMIT $2)
  UNION
  (SELECT id FROM invalid LIMIT $2)
  UNION
  (SELECT g.id FROM open_platform.owners u JOIN LATERAL (SELECT g.id FROM open_platform.grants g WHERE g.state = 'active' AND g.owner_key = u.owner_key ORDER BY g.id LIMIT $2) g ON true WHERE u.closed LIMIT $2)
  UNION
  (SELECT g.id FROM open_platform.owners d JOIN open_platform.apps a ON a.owner_key = d.owner_key JOIN LATERAL (SELECT g.id FROM open_platform.grants g WHERE g.state = 'active' AND g.app_id = a.id ORDER BY g.app_revision, g.id LIMIT $2) g ON true WHERE d.closed LIMIT $2)
)
SELECT g.document, g.granted_at, g.updated_at, g.last_data_read_at
FROM open_platform.grants g
WHERE g.id = ANY(ARRAY(SELECT id FROM candidates ORDER BY id LIMIT $2))
ORDER BY g.id;

-- name: CountPendingConsents :one
SELECT count(*)::bigint
FROM open_platform.consents
WHERE owner_key = $1 AND COALESCE(document->>'Decision', '') = '' AND expires_at > $2;

-- name: RevokeCodeTokens :exec
DELETE FROM open_platform.tokens
WHERE document->>'ConsentID' = $1::text
   OR (grant_id = $2 AND COALESCE(document->>'ConsentID', '') = '');

-- name: DeleteExpiredRequests :execrows
DELETE FROM open_platform.requests r
WHERE (r.actor, r.key) IN (
  SELECT s.actor, s.key FROM open_platform.requests s WHERE s.created_at <= $1 ORDER BY s.created_at, s.actor, s.key LIMIT $2
);

-- name: DeleteExpiredTokens :execrows
DELETE FROM open_platform.tokens t
WHERE t.hash IN (
  SELECT s.hash FROM open_platform.tokens s WHERE s.expires_at <= $1 ORDER BY s.expires_at, s.hash LIMIT $2
);

-- name: DeleteExpiredConsents :execrows
DELETE FROM open_platform.consents c
WHERE c.id IN (
  SELECT s.id FROM open_platform.consents s WHERE s.expires_at <= $1 ORDER BY s.expires_at, s.id LIMIT $2
);

-- name: DeleteExpiredEvents :execrows
DELETE FROM open_platform.events e
WHERE e.id IN (
  SELECT s.id FROM open_platform.events s WHERE s.created_at <= $1 ORDER BY s.created_at, s.id LIMIT $2
);

-- name: DeleteExpiredNotices :execrows
DELETE FROM open_platform.notices n
WHERE n.id IN (
  SELECT s.id FROM open_platform.notices s WHERE s.created_at <= $1 ORDER BY s.created_at, s.id LIMIT $2
);

-- name: DeleteExpiredQuotas :execrows
DELETE FROM open_platform.quotas q
WHERE (q.app_id, q.day) IN (
  SELECT s.app_id, s.day FROM open_platform.quotas s
  WHERE s.day < to_char($1::timestamptz AT TIME ZONE 'UTC', 'YYYY-MM-DD')
  ORDER BY s.day, s.app_id LIMIT $2
);

-- name: DeleteArchivedGrants :execrows
DELETE FROM open_platform.grants
WHERE id IN (
  SELECT g.id FROM open_platform.grants g
  JOIN open_platform.apps a ON a.id = g.app_id
  WHERE a.archived_at IS NOT NULL AND a.archived_at <= $1
    AND NOT EXISTS (SELECT 1 FROM open_platform.tokens t WHERE t.grant_id = g.id)
  ORDER BY a.archived_at, g.id LIMIT $2
);

-- name: DeleteArchivedApps :execrows
DELETE FROM open_platform.apps
WHERE id IN (
  SELECT a.id FROM open_platform.apps a
  WHERE a.archived_at IS NOT NULL AND a.archived_at <= $1
    AND NOT EXISTS (SELECT 1 FROM open_platform.grants g WHERE g.app_id = a.id)
    AND NOT EXISTS (SELECT 1 FROM open_platform.consents c WHERE c.app_id = a.id)
    AND NOT EXISTS (SELECT 1 FROM open_platform.notices n WHERE n.app_id = a.id)
    AND NOT EXISTS (SELECT 1 FROM open_platform.quotas q WHERE q.app_id = a.id)
  ORDER BY a.archived_at, a.id LIMIT $2
);

-- name: GetBacklogSummary :one
SELECT
  LEAST(
    (SELECT g.expires_at FROM open_platform.grants g WHERE g.state = 'active' AND g.expires_at <= $1 ORDER BY g.expires_at, g.id LIMIT 1),
    (SELECT i.invalidated_at FROM open_platform.invalid_revisions i
     WHERE EXISTS (SELECT 1 FROM open_platform.grants g WHERE g.state = 'active' AND g.app_id = i.app_id AND g.app_revision = i.revision)
     ORDER BY i.invalidated_at, i.app_id, i.revision LIMIT 1),
    (SELECT u.closed_at FROM open_platform.owners u WHERE u.closed AND EXISTS (
      SELECT 1 FROM open_platform.grants g WHERE g.owner_key = u.owner_key AND g.state = 'active')
     ORDER BY u.closed_at, u.owner_key LIMIT 1)
  )::timestamptz AS grant_due,
  (SELECT r.created_at + interval '24 hours' FROM open_platform.requests r WHERE r.created_at <= $2 ORDER BY r.created_at, r.actor, r.key LIMIT 1)::timestamptz AS req_due,
  (SELECT t.expires_at FROM open_platform.tokens t WHERE t.expires_at <= $1 ORDER BY t.expires_at, t.hash LIMIT 1)::timestamptz AS tok_due,
  (SELECT c.expires_at + interval '24 hours' FROM open_platform.consents c WHERE c.expires_at <= $2 ORDER BY c.expires_at, c.id LIMIT 1)::timestamptz AS con_due,
  (SELECT e.created_at FROM open_platform.events e WHERE e.created_at <= $3 ORDER BY e.created_at, e.id LIMIT 1)::timestamptz AS evt_due,
  (SELECT n.created_at FROM open_platform.notices n WHERE n.created_at <= $3 ORDER BY n.created_at, n.id LIMIT 1)::timestamptz AS not_due,
  (SELECT ((q.day::date + 2)::timestamp AT TIME ZONE 'UTC') FROM open_platform.quotas q WHERE q.day < to_char($2::timestamptz AT TIME ZONE 'UTC', 'YYYY-MM-DD') ORDER BY q.day, q.app_id LIMIT 1)::timestamptz AS quo_due,
  (SELECT a.archived_at FROM open_platform.apps a WHERE a.archived_at <= $3 AND EXISTS (SELECT 1 FROM open_platform.grants g WHERE g.app_id = a.id AND NOT EXISTS (SELECT 1 FROM open_platform.tokens t WHERE t.grant_id = g.id)) ORDER BY a.archived_at, a.id LIMIT 1)::timestamptz AS archived_grants,
  (SELECT a.archived_at FROM open_platform.apps a WHERE a.archived_at <= $3 AND NOT EXISTS (SELECT 1 FROM open_platform.grants g WHERE g.app_id = a.id) AND NOT EXISTS (SELECT 1 FROM open_platform.consents c WHERE c.app_id = a.id) AND NOT EXISTS (SELECT 1 FROM open_platform.notices n WHERE n.app_id = a.id) AND NOT EXISTS (SELECT 1 FROM open_platform.quotas q WHERE q.app_id = a.id) ORDER BY a.archived_at, a.id LIMIT 1)::timestamptz AS archived_apps;

-- name: MarkClosureCompleted :exec
SELECT open_platform.mark_closure_completed($1::text, $2::text, $3::timestamptz);

-- name: PruneClosureMarkers :one
SELECT open_platform.prune_closure_markers($1::integer)::bigint AS pruned;

-- name: PruneDeliveredOutbox :one
SELECT open_platform.prune_delivered_outbox($1::timestamptz, $2::integer)::bigint AS pruned;

-- name: GetAuditRetentionRevision :one
SELECT revision FROM open_platform.audit_retention WHERE singleton;

-- name: GetCurrentSnapshot :one
SELECT pg_current_snapshot()::text AS snapshot;

-- name: ListAuditEvents :many
SELECT id::text AS id, audit_actor, audit_target, audit_action, audit_school, audit_group, reason, result, audit_time
FROM open_platform.events a
WHERE pg_visible_in_snapshot(recorded_xid, $1::text::pg_snapshot)
  AND EXISTS(
    SELECT 1 FROM jsonb_to_recordset($2::jsonb) s(school text, "group" text, module text)
    WHERE (s.school = '*' OR s.school = a.audit_school)
      AND (s."group" = '*' OR s."group" = a.audit_group)
      AND s.module IN ('*', 'open-platform')
  )
  AND ($3::text = '' OR audit_actor = $3)
  AND ($4::text = '' OR audit_target = $4)
  AND ($5::text = '' OR audit_action = $5)
  AND ($6::timestamptz IS NULL OR audit_time >= $6)
  AND audit_time < $7
  AND ($8::timestamptz IS NULL OR (audit_time, 'open-platform' COLLATE "C", id::text COLLATE "C") < ($8, $9::text COLLATE "C", $10::text COLLATE "C"))
ORDER BY audit_time DESC, id::text COLLATE "C" DESC
LIMIT $11;
