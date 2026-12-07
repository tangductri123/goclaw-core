-- =====================================================================
-- RFC-MEM-01 v8 CONSOLIDATED DDL
-- Target: PostgreSQL 18.6 + pgvector (extension name: vector). Clean empty database.
-- Base: RFC-MEM-01 v5 (sections 4.1 to 4.12, read verbatim from media 04b55c19-3381-53c8-9e59-fa63210a8143)
--       plus v7 key lifecycle (PENDING_KMS -> ACTIVE -> DESTROYING -> DESTROYED).
-- Run as a superuser (or a role that can CREATE ROLE and is allowed to set owners).
-- Fix 1: order = extensions -> roles -> tables + partitions -> ALTER OWNER on every table and partition.
-- Fix 2: RLS tenant_isolation policy on every table, including memory_subject_keys.
-- Fix 3: memory_items_key_guard is SECURITY DEFINER, owned by memory_owner, safe search_path.
-- Fix 4: every function checks current_setting('app.tenant_id', true) IS DISTINCT FROM p_tenant_id -> P0401.
-- Fix 5: two-step key destroy: memory_key_initiate_destroy (ACTIVE -> DESTROYING)
--        and memory_key_destroy_callback (DESTROYING -> DESTROYED, shredding, log, outbox) in one transaction.
-- =====================================================================

BEGIN;

-- ---------- 0. Extensions ----------
CREATE EXTENSION IF NOT EXISTS vector;

-- ---------- 1. Roles (safe if they already exist) ----------
DO $$ BEGIN CREATE ROLE memory_owner NOLOGIN NOSUPERUSER NOBYPASSRLS; EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE ROLE memory_hitl NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE ROLE memory_retention NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE ROLE memory_compliance NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE ROLE app_agent LOGIN NOINHERIT; EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE ROLE outbox_consumer LOGIN BYPASSRLS NOINHERIT; EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE ROLE hitl_svc LOGIN NOINHERIT; EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN CREATE ROLE retention_worker LOGIN NOINHERIT; EXCEPTION WHEN duplicate_object THEN NULL; END $$;
GRANT memory_hitl TO hitl_svc;
GRANT memory_retention TO retention_worker;

-- ---------- 2. Tables and partitions (all CREATE before any ALTER OWNER) ----------

-- 2.1 memory_subject_keys (v7 key states + v5 4.2 tenant policy)
CREATE TABLE memory_subject_keys (
  tenant_id           text NOT NULL,
  subject_key         text NOT NULL,
  key_id              text UNIQUE,
  status              text NOT NULL DEFAULT 'PENDING_KMS'
                      CHECK (status IN ('PENDING_KMS','ACTIVE','DESTROYING','DESTROYED')),
  created_at          timestamptz NOT NULL DEFAULT now(),
  activated_at        timestamptz,
  destroy_started_at  timestamptz,
  destroyed_at        timestamptz,
  kms_destroy_ref     text,
  PRIMARY KEY (tenant_id, subject_key),
  CONSTRAINT ck_key_status CHECK (
    (status = 'PENDING_KMS' AND key_id IS NULL AND activated_at IS NULL
       AND destroy_started_at IS NULL AND destroyed_at IS NULL AND kms_destroy_ref IS NULL)
    OR (status = 'ACTIVE' AND key_id IS NOT NULL AND activated_at IS NOT NULL
       AND destroy_started_at IS NULL AND destroyed_at IS NULL AND kms_destroy_ref IS NULL)
    OR (status = 'DESTROYING' AND key_id IS NOT NULL AND activated_at IS NOT NULL
       AND destroy_started_at IS NOT NULL AND destroyed_at IS NULL AND kms_destroy_ref IS NULL)
    OR (status = 'DESTROYED' AND key_id IS NOT NULL AND activated_at IS NOT NULL
       AND destroy_started_at IS NOT NULL AND destroyed_at IS NOT NULL AND kms_destroy_ref IS NOT NULL)
  )
);
ALTER TABLE memory_subject_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory_subject_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON memory_subject_keys
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
REVOKE ALL ON memory_subject_keys FROM PUBLIC;
GRANT SELECT ON memory_subject_keys TO memory_compliance;

-- 2.2 memory_items (v5 4.3; key_id nullable and required only for PII, per v7)
CREATE TABLE memory_items (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id        text NOT NULL,
  subject_key      text NOT NULL
                   CHECK (subject_key ~ '^[a-z0-9_-]+:[a-z0-9_-]+:[^:]+:[a-z0-9_.-]+$'),
  memory_type      text NOT NULL
                   CHECK (memory_type IN ('fact','preference','decision','event','procedure')),
  content          text,
  content_ct       bytea,
  is_pii           boolean NOT NULL DEFAULT false,
  embedding        vector(1536),
  confidence       real NOT NULL DEFAULT 1.0 CHECK (confidence >= 0 AND confidence <= 1),
  provenance       jsonb NOT NULL DEFAULT '{}'::jsonb,
  provenance_ct    bytea,
  key_id           text,
  idempotency_key  text NOT NULL,
  valid_from       timestamptz NOT NULL,
  valid_to         timestamptz,
  superseded_by    uuid,
  tombstone        text CHECK (tombstone IN ('retracted')),
  source_authority text NOT NULL DEFAULT 'AGENT_INFERRED'
                   CHECK (source_authority IN ('HUMAN_CONFIRMED','AGENT_INFERRED')),
  confirmed_by     text,
  is_frozen        boolean NOT NULL DEFAULT false,
  created_at       timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT uq_memory_tenant_id UNIQUE (tenant_id, id),
  CONSTRAINT uq_memory_idempotency UNIQUE (tenant_id, idempotency_key),
  CONSTRAINT ck_memory_valid_range CHECK (valid_to IS NULL OR valid_to > valid_from),
  CONSTRAINT ck_authority_confirmed CHECK (source_authority = 'AGENT_INFERRED' OR confirmed_by IS NOT NULL),
  CONSTRAINT ck_pii_storage CHECK (
    (is_pii AND content IS NULL AND content_ct IS NOT NULL)
    OR (NOT is_pii AND content IS NOT NULL AND content_ct IS NULL AND provenance_ct IS NULL)
  ),
  CONSTRAINT ck_key_id_pii CHECK (
    (is_pii AND key_id IS NOT NULL) OR (NOT is_pii AND key_id IS NULL)
  ),
  CONSTRAINT ck_pii_provenance CHECK (NOT is_pii OR provenance = '{}'::jsonb),
  CONSTRAINT ck_frozen_closed CHECK (NOT is_frozen OR (valid_to IS NOT NULL AND embedding IS NULL)),
  CONSTRAINT ck_memory_tombstone CHECK (
    tombstone IS NULL OR (
      embedding IS NULL AND valid_to IS NOT NULL AND provenance = '{}'::jsonb
      AND ((is_pii AND content IS NULL) OR (NOT is_pii AND content = '[retracted]'))
    )
  ),
  CONSTRAINT fk_memory_superseded FOREIGN KEY (tenant_id, superseded_by)
    REFERENCES memory_items (tenant_id, id) DEFERRABLE INITIALLY DEFERRED
);
CREATE UNIQUE INDEX uq_memory_active_slot ON memory_items (tenant_id, subject_key) WHERE valid_to IS NULL;
CREATE INDEX idx_memory_slot_history ON memory_items (tenant_id, subject_key, valid_from);
CREATE INDEX idx_memory_active_hnsw ON memory_items USING hnsw (embedding vector_cosine_ops) WHERE valid_to IS NULL;
ALTER TABLE memory_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory_items FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON memory_items
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY frozen_hidden ON memory_items AS RESTRICTIVE FOR SELECT
  USING (NOT is_frozen
         OR pg_has_role(session_user, 'memory_compliance', 'MEMBER')
         OR pg_has_role(session_user, 'memory_retention', 'MEMBER'));
REVOKE ALL ON memory_items FROM PUBLIC;
GRANT SELECT ON memory_items TO app_agent, memory_hitl, memory_retention, memory_compliance;

-- 2.3 memory_outbox (v5 4.6): partitioned by created_at, monthly partitions
CREATE TABLE memory_outbox (
  id           bigint GENERATED ALWAYS AS IDENTITY,
  tenant_id    text NOT NULL,
  memory_id    uuid NOT NULL,
  event_type   text NOT NULL
               CHECK (event_type IN ('created','superseded','retracted','conflict_queued','key_destroyed')),
  payload      jsonb NOT NULL DEFAULT '{}'::jsonb
               CHECK (NOT (payload ? 'content') AND NOT (payload ? 'provenance')),
  created_at   timestamptz NOT NULL DEFAULT now(),
  processed_at timestamptz,
  attempts     int NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  PRIMARY KEY (id, created_at)
) PARTITION BY RANGE (created_at);
CREATE TABLE memory_outbox_default PARTITION OF memory_outbox DEFAULT;
CREATE TABLE memory_outbox_2026_12 PARTITION OF memory_outbox
  FOR VALUES FROM ('2026-12-01') TO ('2027-01-01');
CREATE INDEX idx_outbox_pending ON memory_outbox (id) WHERE processed_at IS NULL;
ALTER TABLE memory_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory_outbox FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON memory_outbox
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
REVOKE ALL ON memory_outbox FROM PUBLIC;
GRANT SELECT ON memory_outbox TO outbox_consumer;
GRANT UPDATE (processed_at, attempts) ON memory_outbox TO outbox_consumer;

-- 2.4 memory_conflicts (v5 4.7). candidate_key_id nullable: non-PII candidates have no key.
CREATE TABLE memory_conflicts (
  id                      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id               text NOT NULL,
  subject_key             text NOT NULL,
  idempotency_key         text NOT NULL,
  blocking_memory_id      uuid NOT NULL,
  candidate_content       text,
  candidate_content_ct    bytea,
  candidate_provenance    jsonb NOT NULL DEFAULT '{}'::jsonb,
  candidate_provenance_ct bytea,
  candidate_key_id        text,
  candidate_authority     text NOT NULL DEFAULT 'AGENT_INFERRED'
                          CHECK (candidate_authority = 'AGENT_INFERRED'),
  status                  text NOT NULL DEFAULT 'PENDING'
                          CHECK (status IN ('PENDING','RESOLVED_HUMAN','DISCARDED')),
  resolved_by             text,
  resolved_at             timestamptz,
  resolution_notes        text,
  created_at              timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT uq_conflict_idem UNIQUE (tenant_id, idempotency_key),
  CONSTRAINT fk_conflict_blocking FOREIGN KEY (tenant_id, blocking_memory_id)
    REFERENCES memory_items (tenant_id, id),
  CONSTRAINT ck_conflict_candidate CHECK (candidate_content IS NOT NULL OR candidate_content_ct IS NOT NULL),
  CONSTRAINT ck_conflict_resolved CHECK (
    (status = 'PENDING' AND resolved_at IS NULL AND resolved_by IS NULL)
    OR (status <> 'PENDING' AND resolved_at IS NOT NULL AND resolved_by IS NOT NULL)
  )
);
ALTER TABLE memory_conflicts ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory_conflicts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON memory_conflicts
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
REVOKE ALL ON memory_conflicts FROM PUBLIC;
GRANT SELECT ON memory_conflicts TO app_agent, memory_hitl, memory_compliance;
GRANT UPDATE (status, resolved_by, resolved_at, resolution_notes, blocking_memory_id) ON memory_conflicts TO memory_hitl;

-- 2.5 memory_erasure_log (v5 4.8, append-only)
CREATE TABLE memory_erasure_log (
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id          text NOT NULL,
  subject_key        text NOT NULL,
  memory_id          uuid,
  action             text NOT NULL CHECK (action IN ('RETRACT','KEY_DESTROY','FREEZE','SHRED_CONFLICT')),
  requested_by       text,
  session_user_name  text NOT NULL DEFAULT session_user,
  rows_affected      int NOT NULL DEFAULT 0,
  requested_at       timestamptz NOT NULL DEFAULT now(),
  completed_at       timestamptz
);
ALTER TABLE memory_erasure_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory_erasure_log FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON memory_erasure_log
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
REVOKE ALL ON memory_erasure_log FROM PUBLIC;
GRANT SELECT ON memory_erasure_log TO memory_compliance;

-- 2.6 memory_archive (v5 4.8, append-only, frozen cold copies)
CREATE TABLE memory_archive (
  archive_id       uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id        text NOT NULL,
  memory_id        uuid NOT NULL,
  subject_key      text NOT NULL,
  memory_type      text NOT NULL,
  content          text,
  content_ct       bytea,
  is_pii           boolean NOT NULL,
  provenance       jsonb NOT NULL DEFAULT '{}'::jsonb,
  provenance_ct    bytea,
  key_id           text,
  valid_from       timestamptz NOT NULL,
  valid_to         timestamptz NOT NULL,
  superseded_by    uuid,
  tombstone        text,
  source_authority text NOT NULL,
  confirmed_by     text,
  archived_at      timestamptz NOT NULL DEFAULT now(),
  is_frozen        boolean NOT NULL DEFAULT true CHECK (is_frozen),
  CONSTRAINT uq_archive_memory UNIQUE (tenant_id, memory_id),
  CONSTRAINT ck_archive_pii CHECK ((is_pii AND content IS NULL AND content_ct IS NOT NULL)
                                   OR (NOT is_pii AND content IS NOT NULL AND content_ct IS NULL))
);
ALTER TABLE memory_archive ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory_archive FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON memory_archive
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
REVOKE ALL ON memory_archive FROM PUBLIC;
GRANT SELECT ON memory_archive TO memory_compliance;

-- ---------- 3. ALTER OWNER on every table and every partition (Fix 1) ----------
ALTER TABLE memory_subject_keys   OWNER TO memory_owner;
ALTER TABLE memory_items          OWNER TO memory_owner;
ALTER TABLE memory_outbox         OWNER TO memory_owner;
ALTER TABLE memory_outbox_default OWNER TO memory_owner;
ALTER TABLE memory_outbox_2026_12 OWNER TO memory_owner;
ALTER TABLE memory_conflicts      OWNER TO memory_owner;
ALTER TABLE memory_erasure_log    OWNER TO memory_owner;
ALTER TABLE memory_archive        OWNER TO memory_owner;

-- ---------- 4. Shared guards ----------

-- 4.1 Forbid DELETE / TRUNCATE (v5 4.5). Row triggers on the partitioned parent are cloned to partitions.
CREATE OR REPLACE FUNCTION trg_forbid_delete_truncate() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  RAISE EXCEPTION '% on %: hard delete and truncate are forbidden', TG_OP, TG_TABLE_NAME
    USING ERRCODE = 'P0401';
END $$;
CREATE OR REPLACE FUNCTION trg_append_only() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  RAISE EXCEPTION '%: append-only', TG_TABLE_NAME USING ERRCODE = 'P0401';
END $$;
ALTER FUNCTION trg_forbid_delete_truncate() OWNER TO memory_owner;
ALTER FUNCTION trg_append_only() OWNER TO memory_owner;
REVOKE ALL ON FUNCTION trg_forbid_delete_truncate() FROM PUBLIC;
REVOKE ALL ON FUNCTION trg_append_only() FROM PUBLIC;

CREATE TRIGGER trg_items_no_delete BEFORE DELETE ON memory_items
  FOR EACH ROW EXECUTE FUNCTION trg_forbid_delete_truncate();
CREATE TRIGGER trg_items_no_truncate BEFORE TRUNCATE ON memory_items
  FOR EACH STATEMENT EXECUTE FUNCTION trg_forbid_delete_truncate();
CREATE TRIGGER trg_keys_no_delete BEFORE DELETE ON memory_subject_keys
  FOR EACH ROW EXECUTE FUNCTION trg_forbid_delete_truncate();
CREATE TRIGGER trg_keys_no_truncate BEFORE TRUNCATE ON memory_subject_keys
  FOR EACH STATEMENT EXECUTE FUNCTION trg_forbid_delete_truncate();
CREATE TRIGGER trg_conflicts_no_delete BEFORE DELETE ON memory_conflicts
  FOR EACH ROW EXECUTE FUNCTION trg_forbid_delete_truncate();
CREATE TRIGGER trg_conflicts_no_truncate BEFORE TRUNCATE ON memory_conflicts
  FOR EACH STATEMENT EXECUTE FUNCTION trg_forbid_delete_truncate();
CREATE TRIGGER trg_outbox_no_delete BEFORE DELETE ON memory_outbox
  FOR EACH ROW EXECUTE FUNCTION trg_forbid_delete_truncate();
CREATE TRIGGER trg_outbox_no_truncate BEFORE TRUNCATE ON memory_outbox
  FOR EACH STATEMENT EXECUTE FUNCTION trg_forbid_delete_truncate();
CREATE TRIGGER trg_erasure_log_no_update BEFORE UPDATE OR DELETE ON memory_erasure_log
  FOR EACH ROW EXECUTE FUNCTION trg_append_only();
CREATE TRIGGER trg_erasure_log_no_truncate BEFORE TRUNCATE ON memory_erasure_log
  FOR EACH STATEMENT EXECUTE FUNCTION trg_forbid_delete_truncate();
CREATE TRIGGER trg_archive_no_update BEFORE UPDATE OR DELETE ON memory_archive
  FOR EACH ROW EXECUTE FUNCTION trg_append_only();
CREATE TRIGGER trg_archive_no_truncate BEFORE TRUNCATE ON memory_archive
  FOR EACH STATEMENT EXECUTE FUNCTION trg_forbid_delete_truncate();

-- 4.2 Subject key state machine (v7). Tenant check is not needed here: it only validates row transitions.
CREATE OR REPLACE FUNCTION memory_subject_keys_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  IF OLD.status = 'DESTROYED' THEN
    RAISE EXCEPTION 'memory_subject_keys: destroyed row is immutable' USING ERRCODE = 'P0401';
  END IF;
  IF OLD.key_id IS NOT NULL AND NEW.key_id IS DISTINCT FROM OLD.key_id THEN
    RAISE EXCEPTION 'memory_subject_keys: key_id is immutable once set' USING ERRCODE = 'P0401';
  END IF;
  IF OLD.destroyed_at IS NOT NULL AND NEW.destroyed_at IS DISTINCT FROM OLD.destroyed_at THEN
    RAISE EXCEPTION 'memory_subject_keys: destroyed_at is write-once' USING ERRCODE = 'P0401';
  END IF;
  IF (OLD.status, NEW.status) NOT IN (
       ('PENDING_KMS','PENDING_KMS'), ('PENDING_KMS','ACTIVE'),
       ('ACTIVE','ACTIVE'), ('ACTIVE','DESTROYING'),
       ('DESTROYING','DESTROYING'), ('DESTROYING','DESTROYED')) THEN
    RAISE EXCEPTION 'memory_subject_keys: invalid transition % -> %', OLD.status, NEW.status USING ERRCODE = 'P0401';
  END IF;
  RETURN NEW;
END $$;
ALTER FUNCTION memory_subject_keys_guard() OWNER TO memory_owner;
REVOKE ALL ON FUNCTION memory_subject_keys_guard() FROM PUBLIC;
CREATE TRIGGER trg_subject_keys_guard BEFORE UPDATE ON memory_subject_keys
  FOR EACH ROW EXECUTE FUNCTION memory_subject_keys_guard();

-- 4.3 memory_items insert guard (v5 4.4): active, unfrozen, untombstoned; HUMAN_CONFIRMED needs HITL session.
CREATE OR REPLACE FUNCTION memory_items_insert_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  IF NEW.valid_to IS NOT NULL OR NEW.is_frozen OR NEW.tombstone IS NOT NULL THEN
    RAISE EXCEPTION 'memory_items: insert must be an active, unfrozen, untombstoned row' USING ERRCODE = 'P0401';
  END IF;
  IF NEW.source_authority = 'HUMAN_CONFIRMED'
     AND NOT pg_has_role(session_user, 'memory_hitl', 'MEMBER') THEN
    RAISE EXCEPTION 'P0403: HITL_REQUIRED' USING ERRCODE = 'P0403';
  END IF;
  RETURN NEW;
END $$;
ALTER FUNCTION memory_items_insert_guard() OWNER TO memory_owner;
REVOKE ALL ON FUNCTION memory_items_insert_guard() FROM PUBLIC;
CREATE TRIGGER trg_memory_items_insert_guard BEFORE INSERT ON memory_items
  FOR EACH ROW EXECUTE FUNCTION memory_items_insert_guard();

-- 4.4 memory_items key guard (Fix 3). SECURITY DEFINER as memory_owner so app_agent never needs SELECT
--     on memory_subject_keys. FOR SHARE blocks a concurrent DESTROYING commit during an insert.
CREATE OR REPLACE FUNCTION memory_items_key_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_status text;
  v_key    text;
BEGIN
  IF NEW.tenant_id IS DISTINCT FROM current_setting('app.tenant_id', true) THEN
    RAISE EXCEPTION 'P0401: tenant mismatch' USING ERRCODE = 'P0401';
  END IF;
  IF NEW.is_pii IS TRUE THEN
    IF NEW.key_id IS NULL THEN
      RAISE EXCEPTION 'P0401: PII_REQUIRES_KEY' USING ERRCODE = 'P0401';
    END IF;
    SELECT k.status, k.key_id INTO v_status, v_key
      FROM memory_subject_keys AS k
     WHERE k.tenant_id = NEW.tenant_id AND k.subject_key = NEW.subject_key
       FOR SHARE;
    IF NOT FOUND OR v_status <> 'ACTIVE' OR v_key IS DISTINCT FROM NEW.key_id THEN
      RAISE EXCEPTION 'P0401: KEY_NOT_ACTIVE_FOR_INSERT' USING ERRCODE = 'P0401';
    END IF;
  ELSIF NEW.key_id IS NOT NULL THEN
    RAISE EXCEPTION 'P0401: NON_PII_KEY_FORBIDDEN' USING ERRCODE = 'P0401';
  END IF;
  RETURN NEW;
END $$;
ALTER FUNCTION memory_items_key_guard() OWNER TO memory_owner;
REVOKE ALL ON FUNCTION memory_items_key_guard() FROM PUBLIC;
CREATE TRIGGER trg_items_key_guard BEFORE INSERT ON memory_items
  FOR EACH ROW EXECUTE FUNCTION memory_items_key_guard();

-- 4.5 memory_items update guard (v5 4.4): freeze (A), close (B), retract (C), drop embedding (D).
CREATE OR REPLACE FUNCTION memory_items_update_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_hitl boolean := pg_has_role(session_user, 'memory_hitl', 'MEMBER');
  v_ret  boolean := pg_has_role(session_user, 'memory_retention', 'MEMBER');
  v_base jsonb;
BEGIN
  IF OLD.is_frozen THEN
    RAISE EXCEPTION 'memory_items: frozen row is immutable' USING ERRCODE = 'P0401';
  END IF;
  -- (A) Freeze: retention only, closed row, no embedding, only is_frozen changes
  IF NEW.is_frozen AND NOT OLD.is_frozen THEN
    IF NOT v_ret THEN
      RAISE EXCEPTION 'P0403: FREEZE_REQUIRES_RETENTION' USING ERRCODE = 'P0403';
    END IF;
    IF OLD.valid_to IS NULL OR NEW.embedding IS NOT NULL THEN
      RAISE EXCEPTION 'memory_items: freeze requires closed row without embedding' USING ERRCODE = 'P0401';
    END IF;
    IF (to_jsonb(NEW) - 'is_frozen') IS DISTINCT FROM (to_jsonb(OLD) - 'is_frozen') THEN
      RAISE EXCEPTION 'memory_items: freeze may only set is_frozen' USING ERRCODE = 'P0401';
    END IF;
    RETURN NEW;
  END IF;
  -- (B) Close (supersede): only valid_to and superseded_by, successor required
  IF OLD.valid_to IS NULL AND NEW.valid_to IS NOT NULL AND NEW.tombstone IS NULL THEN
    IF NEW.superseded_by IS NULL THEN
      RAISE EXCEPTION 'memory_items: close requires successor' USING ERRCODE = 'P0401';
    END IF;
    IF (to_jsonb(NEW) - 'valid_to' - 'superseded_by') IS DISTINCT FROM (to_jsonb(OLD) - 'valid_to' - 'superseded_by') THEN
      RAISE EXCEPTION 'memory_items: close may only set valid_to and superseded_by' USING ERRCODE = 'P0401';
    END IF;
    RETURN NEW;
  END IF;
  -- (C) Retract: HITL only. Clears plaintext and embedding, keeps ciphertext. Tombstone is terminal.
  IF NEW.tombstone = 'retracted' AND OLD.tombstone IS NULL THEN
    IF NOT v_hitl THEN
      RAISE EXCEPTION 'P0403: RETRACT_REQUIRES_HITL' USING ERRCODE = 'P0403';
    END IF;
    v_base := to_jsonb(OLD) - 'valid_to' - 'tombstone' - 'content' - 'provenance' - 'embedding';
    IF v_base IS DISTINCT FROM (to_jsonb(NEW) - 'valid_to' - 'tombstone' - 'content' - 'provenance' - 'embedding') THEN
      RAISE EXCEPTION 'memory_items: retract changed forbidden column' USING ERRCODE = 'P0401';
    END IF;
    RETURN NEW;
  END IF;
  -- (D) Drop embedding of a closed row (warm drop or key destroy): retention or HITL only
  IF OLD.valid_to IS NOT NULL AND OLD.embedding IS NOT NULL AND NEW.embedding IS NULL THEN
    IF NOT (v_ret OR v_hitl) THEN
      RAISE EXCEPTION 'P0403: EMBEDDING_DROP_DENIED' USING ERRCODE = 'P0403';
    END IF;
    IF (to_jsonb(NEW) - 'embedding') IS DISTINCT FROM (to_jsonb(OLD) - 'embedding') THEN
      RAISE EXCEPTION 'memory_items: embedding drop may only null embedding' USING ERRCODE = 'P0401';
    END IF;
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'memory_items: UPDATE not allowed' USING ERRCODE = 'P0401';
END $$;
ALTER FUNCTION memory_items_update_guard() OWNER TO memory_owner;
REVOKE ALL ON FUNCTION memory_items_update_guard() FROM PUBLIC;
CREATE TRIGGER trg_memory_items_update_guard BEFORE UPDATE ON memory_items
  FOR EACH ROW EXECUTE FUNCTION memory_items_update_guard();

-- 4.6 memory_outbox update guard (v5 4.6)
CREATE OR REPLACE FUNCTION memory_outbox_update_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  IF (to_jsonb(NEW) - 'processed_at' - 'attempts') IS DISTINCT FROM (to_jsonb(OLD) - 'processed_at' - 'attempts') THEN
    RAISE EXCEPTION 'memory_outbox: only processed_at and attempts may change' USING ERRCODE = 'P0401';
  END IF;
  IF OLD.processed_at IS NOT NULL AND NEW.processed_at IS DISTINCT FROM OLD.processed_at THEN
    RAISE EXCEPTION 'memory_outbox: processed event cannot be changed' USING ERRCODE = 'P0401';
  END IF;
  IF NEW.attempts < OLD.attempts THEN
    RAISE EXCEPTION 'memory_outbox: attempts cannot decrease' USING ERRCODE = 'P0401';
  END IF;
  RETURN NEW;
END $$;
ALTER FUNCTION memory_outbox_update_guard() OWNER TO memory_owner;
REVOKE ALL ON FUNCTION memory_outbox_update_guard() FROM PUBLIC;
CREATE TRIGGER trg_outbox_update_guard BEFORE UPDATE ON memory_outbox
  FOR EACH ROW EXECUTE FUNCTION memory_outbox_update_guard();

-- 4.7 memory_conflicts guard (v5 4.7). SECURITY DEFINER so the shred branch can read memory_subject_keys.
CREATE OR REPLACE FUNCTION memory_conflicts_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'PENDING' OR NEW.resolved_at IS NOT NULL OR NEW.resolved_by IS NOT NULL THEN
      RAISE EXCEPTION 'memory_conflicts: new conflict must be PENDING' USING ERRCODE = 'P0401';
    END IF;
    RETURN NEW;
  END IF;
  IF NOT pg_has_role(session_user, 'memory_hitl', 'MEMBER') THEN
    RAISE EXCEPTION 'P0403: HITL_REQUIRED' USING ERRCODE = 'P0403';
  END IF;
  IF NEW.blocking_memory_id IS DISTINCT FROM OLD.blocking_memory_id THEN
    RAISE EXCEPTION 'memory_conflicts: blocking_memory_id is immutable' USING ERRCODE = 'P0401';
  END IF;
  -- Shred branch: candidate erased after key destroy. Allowed on any status, only candidate and status fields change.
  IF NEW.candidate_content = '[shredded]' AND OLD.candidate_content IS DISTINCT FROM '[shredded]' THEN
    IF NOT EXISTS (SELECT 1 FROM memory_subject_keys k
                    WHERE k.tenant_id = OLD.tenant_id AND k.subject_key = OLD.subject_key
                      AND k.status = 'DESTROYED') THEN
      RAISE EXCEPTION 'memory_conflicts: shred requires destroyed key' USING ERRCODE = 'P0401';
    END IF;
    IF (to_jsonb(NEW) - 'candidate_content' - 'candidate_content_ct' - 'candidate_provenance'
          - 'candidate_provenance_ct' - 'status' - 'resolved_by' - 'resolved_at')
       IS DISTINCT FROM
       (to_jsonb(OLD) - 'candidate_content' - 'candidate_content_ct' - 'candidate_provenance'
          - 'candidate_provenance_ct' - 'status' - 'resolved_by' - 'resolved_at') THEN
      RAISE EXCEPTION 'memory_conflicts: shred changed forbidden column' USING ERRCODE = 'P0401';
    END IF;
    RETURN NEW;
  END IF;
  -- Normal HITL resolution
  IF OLD.status <> 'PENDING' THEN
    RAISE EXCEPTION 'memory_conflicts: resolved row is immutable' USING ERRCODE = 'P0401';
  END IF;
  IF NEW.status NOT IN ('RESOLVED_HUMAN','DISCARDED') THEN
    RAISE EXCEPTION 'memory_conflicts: PENDING may only move to RESOLVED_HUMAN or DISCARDED' USING ERRCODE = 'P0401';
  END IF;
  IF (to_jsonb(NEW) - 'status' - 'resolved_by' - 'resolved_at' - 'resolution_notes')
     IS DISTINCT FROM
     (to_jsonb(OLD) - 'status' - 'resolved_by' - 'resolved_at' - 'resolution_notes') THEN
    RAISE EXCEPTION 'memory_conflicts: column not allowed' USING ERRCODE = 'P0401';
  END IF;
  RETURN NEW;
END $$;
ALTER FUNCTION memory_conflicts_guard() OWNER TO memory_owner;
REVOKE ALL ON FUNCTION memory_conflicts_guard() FROM PUBLIC;
CREATE TRIGGER trg_conflicts_guard BEFORE INSERT OR UPDATE ON memory_conflicts
  FOR EACH ROW EXECUTE FUNCTION memory_conflicts_guard();

-- ---------- 5. Key lifecycle (v7) with tenant checks (Fix 4) ----------

-- 5.1 get_or_create_subject_key: creates PENDING_KMS row if missing
CREATE OR REPLACE FUNCTION get_or_create_subject_key(p_tenant_id text, p_subject_key text)
RETURNS TABLE (out_tenant_id text, out_subject_key text, out_key_id text, out_status text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  IF current_setting('app.tenant_id', true) IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'P0401: tenant mismatch' USING ERRCODE = 'P0401';
  END IF;
  INSERT INTO memory_subject_keys AS k (tenant_id, subject_key)
  VALUES (p_tenant_id, p_subject_key)
  ON CONFLICT ON CONSTRAINT memory_subject_keys_pkey DO NOTHING;
  RETURN QUERY
    SELECT k.tenant_id, k.subject_key, k.key_id, k.status
      FROM memory_subject_keys AS k
     WHERE k.tenant_id = p_tenant_id AND k.subject_key = p_subject_key;
END $$;

-- 5.2 activate_subject_key: PENDING_KMS -> ACTIVE after KMS created the key with p_key_id
CREATE OR REPLACE FUNCTION activate_subject_key(p_tenant_id text, p_subject_key text, p_key_id text)
RETURNS TABLE (out_outcome text, out_key_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_status text;
  v_key    text;
BEGIN
  IF current_setting('app.tenant_id', true) IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'P0401: tenant mismatch' USING ERRCODE = 'P0401';
  END IF;
  IF p_key_id IS NULL OR length(p_key_id) = 0 THEN
    RAISE EXCEPTION 'P0401: KEY_ID_REQUIRED' USING ERRCODE = 'P0401';
  END IF;
  UPDATE memory_subject_keys AS k
     SET status = 'ACTIVE', key_id = p_key_id, activated_at = clock_timestamp()
   WHERE k.tenant_id = p_tenant_id AND k.subject_key = p_subject_key AND k.status = 'PENDING_KMS';
  IF FOUND THEN
    RETURN QUERY SELECT 'ACTIVATED'::text, p_key_id;
    RETURN;
  END IF;
  SELECT k.status, k.key_id INTO v_status, v_key
    FROM memory_subject_keys AS k
   WHERE k.tenant_id = p_tenant_id AND k.subject_key = p_subject_key;
  IF v_status = 'ACTIVE' AND v_key = p_key_id THEN
    RETURN QUERY SELECT 'ALREADY_ACTIVE'::text, v_key;
    RETURN;
  END IF;
  RAISE EXCEPTION 'P0401: KEY_NOT_PENDING (status %)', v_status USING ERRCODE = 'P0401';
END $$;

-- ---------- 6. Core write path (v5 4.10) ----------
CREATE OR REPLACE FUNCTION _memory_supersede_core(
  p_tenant_id text, p_subject_key text, p_memory_type text,
  p_content text, p_content_ct bytea, p_is_pii boolean,
  p_embedding vector(1536), p_confidence real,
  p_provenance jsonb, p_provenance_ct bytea,
  p_idempotency_key text, p_expected_prev_id uuid,
  p_authority text, p_confirmed_by text, p_block_on_human boolean
) RETURNS TABLE (outcome text, memory_id uuid, conflict_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_now      timestamptz := clock_timestamp();
  v_prev     memory_items%ROWTYPE;
  v_new_id   uuid := gen_random_uuid();
  v_key      text;
  v_replay   uuid;
  v_conflict uuid;
BEGIN
  IF current_setting('app.tenant_id', true) IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'P0401: tenant mismatch' USING ERRCODE = 'P0401';
  END IF;
  IF (p_is_pii AND p_content_ct IS NULL) OR (NOT p_is_pii AND p_content IS NULL) THEN
    RAISE EXCEPTION 'P0401: payload does not match is_pii' USING ERRCODE = 'P0401';
  END IF;

  PERFORM pg_advisory_xact_lock(hashtext(p_tenant_id), hashtext(p_subject_key));

  -- 1. Idempotency: replay creates nothing
  SELECT i.id INTO v_replay FROM memory_items i
   WHERE i.tenant_id = p_tenant_id AND i.idempotency_key = p_idempotency_key;
  IF v_replay IS NOT NULL THEN
    RETURN QUERY SELECT 'IDEMPOTENT_REPLAY'::text, v_replay, NULL::uuid; RETURN;
  END IF;
  SELECT c.id INTO v_conflict FROM memory_conflicts c
   WHERE c.tenant_id = p_tenant_id AND c.idempotency_key = 'conf:' || p_idempotency_key;
  IF v_conflict IS NOT NULL THEN
    RETURN QUERY SELECT 'QUEUED_HITL'::text, NULL::uuid, v_conflict; RETURN;
  END IF;

  -- 2. Current slot
  SELECT * INTO v_prev FROM memory_items i
   WHERE i.tenant_id = p_tenant_id AND i.subject_key = p_subject_key AND i.valid_to IS NULL;

  -- 3. CAS
  IF v_prev.id IS DISTINCT FROM p_expected_prev_id THEN
    RAISE EXCEPTION 'P0409: slot changed' USING ERRCODE = 'P0409';
  END IF;

  -- 4. PII needs an ACTIVE key (the key guard trigger re-checks this with FOR SHARE)
  IF p_is_pii THEN
    SELECT k.key_id INTO v_key FROM memory_subject_keys k
     WHERE k.tenant_id = p_tenant_id AND k.subject_key = p_subject_key AND k.status = 'ACTIVE';
    IF v_key IS NULL THEN
      RAISE EXCEPTION 'P0401: KEY_NOT_ACTIVE' USING ERRCODE = 'P0401';
    END IF;
  END IF;

  -- 5. Blocked by a HUMAN_CONFIRMED active row: queue for HITL, do not raise
  IF p_block_on_human AND v_prev.id IS NOT NULL AND v_prev.source_authority = 'HUMAN_CONFIRMED' THEN
    INSERT INTO memory_conflicts (tenant_id, subject_key, idempotency_key, blocking_memory_id,
      candidate_content, candidate_content_ct, candidate_provenance, candidate_provenance_ct, candidate_key_id)
    VALUES (p_tenant_id, p_subject_key, 'conf:' || p_idempotency_key, v_prev.id,
      CASE WHEN p_is_pii THEN NULL ELSE p_content END, p_content_ct,
      CASE WHEN p_is_pii THEN '{}'::jsonb ELSE p_provenance END, p_provenance_ct, v_key)
    RETURNING id INTO v_conflict;
    INSERT INTO memory_outbox (tenant_id, memory_id, event_type, payload)
      VALUES (p_tenant_id, v_prev.id, 'conflict_queued', jsonb_build_object('subject_key', p_subject_key));
    RETURN QUERY SELECT 'QUEUED_HITL'::text, NULL::uuid, v_conflict; RETURN;
  END IF;

  -- 6. Close previous row, then insert new row, same transaction
  IF v_prev.id IS NOT NULL THEN
    IF v_now <= v_prev.valid_from THEN
      RAISE EXCEPTION 'P0401: valid_from must strictly increase' USING ERRCODE = 'P0401';
    END IF;
    UPDATE memory_items SET valid_to = v_now, superseded_by = v_new_id WHERE id = v_prev.id;
    INSERT INTO memory_outbox (tenant_id, memory_id, event_type, payload)
      VALUES (p_tenant_id, v_prev.id, 'superseded', jsonb_build_object('subject_key', p_subject_key, 'successor_id', v_new_id));
  END IF;

  INSERT INTO memory_items (id, tenant_id, subject_key, memory_type, content, content_ct, is_pii,
    embedding, confidence, provenance, provenance_ct, key_id, idempotency_key, valid_from,
    source_authority, confirmed_by)
  VALUES (v_new_id, p_tenant_id, p_subject_key, p_memory_type,
    CASE WHEN p_is_pii THEN NULL ELSE p_content END, p_content_ct, p_is_pii,
    p_embedding, p_confidence,
    CASE WHEN p_is_pii THEN '{}'::jsonb ELSE p_provenance END, p_provenance_ct,
    CASE WHEN p_is_pii THEN v_key ELSE NULL END, p_idempotency_key, v_now, p_authority, p_confirmed_by);

  INSERT INTO memory_outbox (tenant_id, memory_id, event_type, payload)
    VALUES (p_tenant_id, v_new_id, 'created', jsonb_build_object('subject_key', p_subject_key, 'prev_id', v_prev.id));

  RETURN QUERY SELECT CASE WHEN v_prev.id IS NULL THEN 'CREATED' ELSE 'SUPERSEDED' END::text, v_new_id, NULL::uuid;
END $$;
ALTER FUNCTION _memory_supersede_core(text, text, text, text, bytea, boolean, vector, real, jsonb, bytea, text, uuid, text, text, boolean) OWNER TO memory_owner;
REVOKE ALL ON FUNCTION _memory_supersede_core(text, text, text, text, bytea, boolean, vector, real, jsonb, bytea, text, uuid, text, text, boolean) FROM PUBLIC;

-- ---------- 7. Public surface (v5 4.11) ----------

-- 7.1 app_agent: hardcoded AGENT_INFERRED, no authority parameter
CREATE OR REPLACE FUNCTION supersede_memory_item(
  p_tenant_id text, p_subject_key text, p_memory_type text,
  p_content text, p_content_ct bytea, p_is_pii boolean,
  p_embedding vector(1536), p_confidence real,
  p_provenance jsonb, p_provenance_ct bytea,
  p_idempotency_key text, p_expected_prev_id uuid
) RETURNS TABLE (outcome text, memory_id uuid, conflict_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  IF current_setting('app.tenant_id', true) IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'P0401: tenant mismatch' USING ERRCODE = 'P0401';
  END IF;
  RETURN QUERY SELECT * FROM _memory_supersede_core(
    p_tenant_id, p_subject_key, p_memory_type, p_content, p_content_ct, p_is_pii,
    p_embedding, p_confidence, p_provenance, p_provenance_ct,
    p_idempotency_key, p_expected_prev_id, 'AGENT_INFERRED', NULL, true);
END $$;

-- 7.2 HITL only: requires HITL session and confirmed_by
CREATE OR REPLACE FUNCTION supersede_memory_item_hitl(
  p_tenant_id text, p_subject_key text, p_memory_type text,
  p_content text, p_content_ct bytea, p_is_pii boolean,
  p_embedding vector(1536), p_confidence real,
  p_provenance jsonb, p_provenance_ct bytea,
  p_idempotency_key text, p_expected_prev_id uuid,
  p_confirmed_by text
) RETURNS TABLE (outcome text, memory_id uuid, conflict_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
  IF current_setting('app.tenant_id', true) IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'P0401: tenant mismatch' USING ERRCODE = 'P0401';
  END IF;
  IF NOT pg_has_role(session_user, 'memory_hitl', 'MEMBER') THEN
    RAISE EXCEPTION 'P0403: HITL_REQUIRED' USING ERRCODE = 'P0403';
  END IF;
  IF p_confirmed_by IS NULL THEN
    RAISE EXCEPTION 'P0403: confirmed_by required' USING ERRCODE = 'P0403';
  END IF;
  RETURN QUERY SELECT * FROM _memory_supersede_core(
    p_tenant_id, p_subject_key, p_memory_type, p_content, p_content_ct, p_is_pii,
    p_embedding, p_confidence, p_provenance, p_provenance_ct,
    p_idempotency_key, p_expected_prev_id, 'HUMAN_CONFIRMED', p_confirmed_by, false);
END $$;

-- ---------- 8. Retract, key destroy (Fix 5), retention ----------

-- 8.1 Manual retract of one row (v5 4.12). Frozen rows raise P0401 through the update guard.
CREATE OR REPLACE FUNCTION retract_memory_item(p_tenant_id text, p_memory_id uuid, p_requested_by text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE v_row memory_items%ROWTYPE;
BEGIN
  IF current_setting('app.tenant_id', true) IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'P0401: tenant mismatch' USING ERRCODE = 'P0401';
  END IF;
  IF NOT pg_has_role(session_user, 'memory_hitl', 'MEMBER') THEN
    RAISE EXCEPTION 'P0403: RETRACT_REQUIRES_HITL' USING ERRCODE = 'P0403';
  END IF;
  SELECT * INTO v_row FROM memory_items WHERE tenant_id = p_tenant_id AND id = p_memory_id FOR UPDATE;
  IF NOT FOUND OR v_row.tombstone IS NOT NULL THEN
    RAISE EXCEPTION 'P0401: nothing to retract' USING ERRCODE = 'P0401';
  END IF;
  UPDATE memory_items SET
    content    = CASE WHEN v_row.is_pii THEN NULL ELSE '[retracted]' END,
    provenance = '{}'::jsonb,
    embedding  = NULL,
    valid_to   = COALESCE(valid_to, clock_timestamp()),
    tombstone  = 'retracted'
  WHERE id = p_memory_id;
  INSERT INTO memory_outbox (tenant_id, memory_id, event_type, payload)
    VALUES (p_tenant_id, p_memory_id, 'retracted', jsonb_build_object('subject_key', v_row.subject_key));
  INSERT INTO memory_erasure_log (tenant_id, subject_key, memory_id, action, requested_by, rows_affected, completed_at)
    VALUES (p_tenant_id, v_row.subject_key, p_memory_id, 'RETRACT', p_requested_by, 1, clock_timestamp());
END $$;

-- 8.2 Step 1 of key destroy: ACTIVE -> DESTROYING. Writes to the subject are blocked by the key guard from here on.
CREATE OR REPLACE FUNCTION memory_key_initiate_destroy(p_tenant_id text, p_subject_key text, p_requested_by text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE v_status text;
BEGIN
  IF current_setting('app.tenant_id', true) IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'P0401: tenant mismatch' USING ERRCODE = 'P0401';
  END IF;
  IF NOT pg_has_role(session_user, 'memory_hitl', 'MEMBER') THEN
    RAISE EXCEPTION 'P0403: KEY_DESTROY_REQUIRES_HITL' USING ERRCODE = 'P0403';
  END IF;
  IF p_requested_by IS NULL THEN
    RAISE EXCEPTION 'P0403: requested_by required' USING ERRCODE = 'P0403';
  END IF;
  SELECT k.status INTO v_status FROM memory_subject_keys k
   WHERE k.tenant_id = p_tenant_id AND k.subject_key = p_subject_key FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'P0401: KEY_NOT_FOUND' USING ERRCODE = 'P0401';
  END IF;
  IF v_status = 'ACTIVE' THEN
    UPDATE memory_subject_keys SET status = 'DESTROYING', destroy_started_at = clock_timestamp()
     WHERE tenant_id = p_tenant_id AND subject_key = p_subject_key;
    RETURN 'DESTROYING';
  ELSIF v_status IN ('DESTROYING', 'DESTROYED') THEN
    RETURN v_status;
  END IF;
  RAISE EXCEPTION 'P0401: KEY_NOT_ACTIVE (status %)', v_status USING ERRCODE = 'P0401';
END $$;

-- 8.3 Step 2 of key destroy, after KMS confirms key destruction: DESTROYING -> DESTROYED, real shredding.
--     One transaction: status, retract active rows, drop embeddings, shred candidates, log, outbox.
CREATE OR REPLACE FUNCTION memory_key_destroy_callback(
  p_tenant_id text, p_subject_key text, p_kms_destroy_ref text, p_requested_by text
) RETURNS int LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
  v_status text;
  v_n_retract int := 0;
  v_n_emb     int := 0;
  v_n_conf    int := 0;
BEGIN
  IF current_setting('app.tenant_id', true) IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'P0401: tenant mismatch' USING ERRCODE = 'P0401';
  END IF;
  IF NOT pg_has_role(session_user, 'memory_hitl', 'MEMBER') THEN
    RAISE EXCEPTION 'P0403: KEY_DESTROY_REQUIRES_HITL' USING ERRCODE = 'P0403';
  END IF;
  IF p_kms_destroy_ref IS NULL OR length(p_kms_destroy_ref) = 0 THEN
    RAISE EXCEPTION 'P0401: KMS_DESTROY_REF_REQUIRED' USING ERRCODE = 'P0401';
  END IF;
  IF p_requested_by IS NULL THEN
    RAISE EXCEPTION 'P0403: requested_by required' USING ERRCODE = 'P0403';
  END IF;

  SELECT k.status INTO v_status FROM memory_subject_keys k
   WHERE k.tenant_id = p_tenant_id AND k.subject_key = p_subject_key FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'P0401: KEY_NOT_FOUND' USING ERRCODE = 'P0401';
  END IF;
  IF v_status = 'DESTROYED' THEN
    RETURN 0;  -- idempotent replay of the callback
  END IF;
  IF v_status <> 'DESTROYING' THEN
    RAISE EXCEPTION 'P0401: KEY_NOT_DESTROYING (status %)', v_status USING ERRCODE = 'P0401';
  END IF;

  -- 1. Status: DESTROYING -> DESTROYED
  UPDATE memory_subject_keys SET
    status = 'DESTROYED',
    destroyed_at = clock_timestamp(),
    kms_destroy_ref = p_kms_destroy_ref
   WHERE tenant_id = p_tenant_id AND subject_key = p_subject_key AND status = 'DESTROYING';

  -- 2. Retract every active, unfrozen row of the subject (HITL branch of the update guard)
  UPDATE memory_items SET
    content    = CASE WHEN is_pii THEN NULL ELSE '[retracted]' END,
    provenance = '{}'::jsonb,
    embedding  = NULL,
    valid_to   = clock_timestamp(),
    tombstone  = 'retracted'
   WHERE tenant_id = p_tenant_id AND subject_key = p_subject_key
     AND valid_to IS NULL AND tombstone IS NULL AND NOT is_frozen;
  GET DIAGNOSTICS v_n_retract = ROW_COUNT;

  -- 3. Drop embeddings of closed, unfrozen rows
  UPDATE memory_items SET embedding = NULL
   WHERE tenant_id = p_tenant_id AND subject_key = p_subject_key
     AND valid_to IS NOT NULL AND embedding IS NOT NULL AND NOT is_frozen;
  GET DIAGNOSTICS v_n_emb = ROW_COUNT;

  -- 4. Shred candidates in conflicts (PENDING becomes DISCARDED)
  UPDATE memory_conflicts SET
    candidate_content = '[shredded]', candidate_content_ct = NULL,
    candidate_provenance = '{}'::jsonb, candidate_provenance_ct = NULL,
    status = CASE WHEN status = 'PENDING' THEN 'DISCARDED' ELSE status END,
    resolved_by = COALESCE(resolved_by, 'key_destroy:' || p_requested_by),
    resolved_at = COALESCE(resolved_at, clock_timestamp())
   WHERE tenant_id = p_tenant_id AND subject_key = p_subject_key
     AND candidate_content IS DISTINCT FROM '[shredded]';
  GET DIAGNOSTICS v_n_conf = ROW_COUNT;

  -- 5. Audit log
  INSERT INTO memory_erasure_log (tenant_id, subject_key, action, requested_by, rows_affected, completed_at)
    VALUES (p_tenant_id, p_subject_key, 'KEY_DESTROY', p_requested_by,
            v_n_retract + v_n_emb + v_n_conf, clock_timestamp());

  -- 6. Outbox. memory_id is NOT NULL, so the zero UUID is used (same as v5 4.12).
  INSERT INTO memory_outbox (tenant_id, memory_id, event_type, payload)
    VALUES (p_tenant_id, '00000000-0000-0000-0000-000000000000'::uuid, 'key_destroyed',
            jsonb_build_object('subject_key', p_subject_key));

  RETURN v_n_retract;
END $$;

-- 8.4 Warm drop: drop embeddings of rows closed more than 180 days ago
CREATE OR REPLACE FUNCTION memory_warm_drop(p_tenant_id text) RETURNS int
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE v_n int;
BEGIN
  IF current_setting('app.tenant_id', true) IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'P0401: tenant mismatch' USING ERRCODE = 'P0401';
  END IF;
  IF NOT (pg_has_role(session_user, 'memory_retention', 'MEMBER') OR pg_has_role(session_user, 'memory_hitl', 'MEMBER')) THEN
    RAISE EXCEPTION 'P0403: RETENTION_REQUIRED' USING ERRCODE = 'P0403';
  END IF;
  UPDATE memory_items SET embedding = NULL
   WHERE tenant_id = p_tenant_id AND valid_to < clock_timestamp() - interval '180 days'
     AND embedding IS NOT NULL AND NOT is_frozen;
  GET DIAGNOSTICS v_n = ROW_COUNT;
  RETURN v_n;
END $$;

-- 8.5 Freeze cold: copy rows closed more than 365 days ago into memory_archive, then freeze them
CREATE OR REPLACE FUNCTION memory_freeze_cold(p_tenant_id text) RETURNS int
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE v_n int;
BEGIN
  IF current_setting('app.tenant_id', true) IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'P0401: tenant mismatch' USING ERRCODE = 'P0401';
  END IF;
  IF NOT pg_has_role(session_user, 'memory_retention', 'MEMBER') THEN
    RAISE EXCEPTION 'P0403: FREEZE_REQUIRES_RETENTION' USING ERRCODE = 'P0403';
  END IF;
  INSERT INTO memory_archive (tenant_id, memory_id, subject_key, memory_type, content, content_ct, is_pii,
    provenance, provenance_ct, key_id, valid_from, valid_to, superseded_by, tombstone, source_authority, confirmed_by)
  SELECT i.tenant_id, i.id, i.subject_key, i.memory_type, i.content, i.content_ct, i.is_pii,
    i.provenance, i.provenance_ct, i.key_id, i.valid_from, i.valid_to, i.superseded_by, i.tombstone,
    i.source_authority, i.confirmed_by
  FROM memory_items i
  WHERE i.tenant_id = p_tenant_id AND i.valid_to < clock_timestamp() - interval '365 days'
    AND i.embedding IS NULL AND NOT i.is_frozen
  ON CONFLICT (tenant_id, memory_id) DO NOTHING;
  UPDATE memory_items SET is_frozen = true
   WHERE tenant_id = p_tenant_id AND valid_to < clock_timestamp() - interval '365 days'
     AND embedding IS NULL AND NOT is_frozen;
  GET DIAGNOSTICS v_n = ROW_COUNT;
  INSERT INTO memory_erasure_log (tenant_id, subject_key, action, requested_by, rows_affected, completed_at)
    VALUES (p_tenant_id, '*', 'FREEZE', 'memory_retention', v_n, clock_timestamp());
  RETURN v_n;
END $$;

-- ---------- 9. Owners and function privileges ----------
ALTER FUNCTION get_or_create_subject_key(text, text) OWNER TO memory_owner;
ALTER FUNCTION activate_subject_key(text, text, text) OWNER TO memory_owner;
ALTER FUNCTION supersede_memory_item(text, text, text, text, bytea, boolean, vector, real, jsonb, bytea, text, uuid) OWNER TO memory_owner;
ALTER FUNCTION supersede_memory_item_hitl(text, text, text, text, bytea, boolean, vector, real, jsonb, bytea, text, uuid, text) OWNER TO memory_owner;
ALTER FUNCTION retract_memory_item(text, uuid, text) OWNER TO memory_owner;
ALTER FUNCTION memory_key_initiate_destroy(text, text, text) OWNER TO memory_owner;
ALTER FUNCTION memory_key_destroy_callback(text, text, text, text) OWNER TO memory_owner;
ALTER FUNCTION memory_warm_drop(text) OWNER TO memory_owner;
ALTER FUNCTION memory_freeze_cold(text) OWNER TO memory_owner;

REVOKE ALL ON FUNCTION get_or_create_subject_key(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION activate_subject_key(text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION supersede_memory_item(text, text, text, text, bytea, boolean, vector, real, jsonb, bytea, text, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION supersede_memory_item_hitl(text, text, text, text, bytea, boolean, vector, real, jsonb, bytea, text, uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION retract_memory_item(text, uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION memory_key_initiate_destroy(text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION memory_key_destroy_callback(text, text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION memory_warm_drop(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION memory_freeze_cold(text) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION get_or_create_subject_key(text, text) TO app_agent, memory_hitl;
GRANT EXECUTE ON FUNCTION activate_subject_key(text, text, text) TO memory_hitl;
GRANT EXECUTE ON FUNCTION supersede_memory_item(text, text, text, text, bytea, boolean, vector, real, jsonb, bytea, text, uuid) TO app_agent, memory_hitl;
GRANT EXECUTE ON FUNCTION supersede_memory_item_hitl(text, text, text, text, bytea, boolean, vector, real, jsonb, bytea, text, uuid, text) TO memory_hitl;
GRANT EXECUTE ON FUNCTION retract_memory_item(text, uuid, text) TO memory_hitl;
GRANT EXECUTE ON FUNCTION memory_key_initiate_destroy(text, text, text) TO memory_hitl;
GRANT EXECUTE ON FUNCTION memory_key_destroy_callback(text, text, text, text) TO memory_hitl;
GRANT EXECUTE ON FUNCTION memory_warm_drop(text) TO memory_retention, memory_hitl;
GRANT EXECUTE ON FUNCTION memory_freeze_cold(text) TO memory_retention;

COMMIT;
