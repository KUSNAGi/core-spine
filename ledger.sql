-- Core Spine v1. Initialize a new local database through the sole writer.
-- Run the four connection PRAGMAs on every writer connection.
-- Read-only replay uses query_only and must verify user_version.
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA busy_timeout = 5000;

BEGIN IMMEDIATE;

-- All epoch timestamps are integer UTC milliseconds. SHA-256/HMAC digests
-- use lowercase hexadecimal. exact fixture replay uses canonical JSON.
CREATE TABLE sessions (
  session_id TEXT PRIMARY KEY CHECK (length(session_id) > 0),
  opened_at_ms INTEGER NOT NULL CHECK (opened_at_ms >= 0),
  protocol_version TEXT NOT NULL CHECK (protocol_version = '2025-11-25'),
  policy_hash TEXT NOT NULL CHECK (
    length(policy_hash) = 64 AND policy_hash NOT GLOB '*[^0-9a-f]*'
  ),
  capture_mode TEXT NOT NULL CHECK (
    capture_mode IN ('FIXTURE', 'METADATA_ONLY')
  )
) STRICT;

CREATE TABLE events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id TEXT NOT NULL REFERENCES sessions(session_id),
  event_at_ms INTEGER NOT NULL CHECK (event_at_ms >= 0),
  kind TEXT NOT NULL CHECK (
    kind IN ('INTENT', 'RESULT', 'UNKNOWN', 'TAINT', 'SEAL')
  ),
  intent_seq INTEGER REFERENCES events(seq),
  taint_head_seq INTEGER REFERENCES events(seq),
  origin_taint_seq INTEGER REFERENCES events(seq),
  call_id TEXT CHECK (length(call_id) > 0),
  server_id TEXT CHECK (length(server_id) > 0),
  tool_id TEXT CHECK (length(tool_id) > 0),
  request_digest TEXT CHECK (
    length(request_digest) = 64 AND request_digest NOT GLOB '*[^0-9a-f]*'
  ),
  source_class TEXT CHECK (
    source_class IN ('TRUSTED', 'UNTRUSTED', 'UNCLASSIFIED')
  ),
  authorization TEXT CHECK (
    authorization IN ('ALLOWLIST', 'APPROVED', 'DENIED')
  ),
  -- Identifier only. No grant token is stored. A successful intent consumes it.
  grant_id TEXT UNIQUE CHECK (length(grant_id) > 0),
  reason_code TEXT NOT NULL CHECK (length(reason_code) > 0),
  outcome TEXT CHECK (
    outcome IN ('TOOL_REPLY', 'TOOL_ERROR', 'DENIED', 'FAILED_BEFORE_DISPATCH')
  ),
  -- JSON Pointer into the source response or handoff envelope. The empty
  -- pointer denotes the entire value. No payload text is used as provenance.
  source_pointer TEXT CHECK (
    source_pointer = '' OR substr(source_pointer, 1, 1) = '/'
  ),
  payload_json TEXT CHECK (payload_json IS NULL OR json_valid(payload_json)),
  CHECK (
    (kind = 'INTENT'
      AND intent_seq IS NULL AND origin_taint_seq IS NULL
      AND call_id IS NOT NULL AND server_id IS NOT NULL AND tool_id IS NOT NULL
      AND request_digest IS NOT NULL AND source_class IS NOT NULL
      AND authorization IS NOT NULL AND outcome IS NULL AND source_pointer IS NULL
      AND ((authorization = 'APPROVED' AND grant_id IS NOT NULL)
        OR (authorization IN ('ALLOWLIST', 'DENIED') AND grant_id IS NULL))
      AND (authorization = 'DENIED' OR source_class <> 'UNCLASSIFIED')
      AND (authorization <> 'DENIED' OR payload_json IS NULL))
    OR
    (kind = 'RESULT'
      AND intent_seq IS NOT NULL AND taint_head_seq IS NULL AND origin_taint_seq IS NULL
      AND call_id IS NULL AND server_id IS NULL AND tool_id IS NULL
      AND request_digest IS NULL AND source_class IS NULL AND authorization IS NULL
      AND grant_id IS NULL AND outcome IS NOT NULL AND source_pointer IS NULL
      AND (outcome IN ('TOOL_REPLY', 'TOOL_ERROR') OR payload_json IS NULL))
    OR
    (kind = 'UNKNOWN'
      AND intent_seq IS NOT NULL AND taint_head_seq IS NULL AND origin_taint_seq IS NULL
      AND call_id IS NULL AND server_id IS NULL AND tool_id IS NULL
      AND request_digest IS NULL AND source_class IS NULL AND authorization IS NULL
      AND grant_id IS NULL AND outcome IS NULL AND source_pointer IS NULL
      AND payload_json IS NULL AND reason_code = 'OUTCOME_UNCONFIRMED')
    OR
    (kind = 'TAINT'
      AND taint_head_seq IS NULL AND call_id IS NULL AND server_id IS NULL
      AND tool_id IS NULL AND request_digest IS NULL AND source_class IS NULL
      AND authorization IS NULL AND grant_id IS NULL AND outcome IS NULL
      AND source_pointer IS NOT NULL AND payload_json IS NULL
      AND ((reason_code = 'UNTRUSTED_RESPONSE' AND intent_seq IS NOT NULL
          AND origin_taint_seq IS NULL)
        OR (reason_code = 'INHERITED_TAINT' AND intent_seq IS NULL
          AND origin_taint_seq IS NOT NULL)))
    OR
    (kind = 'SEAL'
      AND intent_seq IS NULL AND taint_head_seq IS NULL AND origin_taint_seq IS NULL
      AND call_id IS NULL AND server_id IS NULL AND tool_id IS NULL
      AND request_digest IS NULL AND source_class IS NULL AND authorization IS NULL
      AND grant_id IS NULL AND outcome IS NULL AND source_pointer IS NULL
      AND payload_json IS NULL AND reason_code IN ('SESSION_CLOSED', 'STRIKE_LIMIT', 'OUTCOME_UNKNOWN'))
  )
) STRICT;

CREATE INDEX events_by_session ON events(session_id, seq);
CREATE UNIQUE INDEX intent_call_id ON events(session_id, call_id)
  WHERE kind = 'INTENT';
CREATE UNIQUE INDEX one_terminal_per_intent ON events(intent_seq)
  WHERE kind IN ('RESULT', 'UNKNOWN');
CREATE UNIQUE INDEX one_response_taint_per_intent ON events(intent_seq)
  WHERE kind = 'TAINT' AND intent_seq IS NOT NULL;
CREATE UNIQUE INDEX one_seal_per_session ON events(session_id)
  WHERE kind = 'SEAL';

CREATE TRIGGER sessions_no_update BEFORE UPDATE ON sessions
BEGIN
  SELECT RAISE(ABORT, 'sessions are append-only');
END;

CREATE TRIGGER sessions_no_delete BEFORE DELETE ON sessions
BEGIN
  SELECT RAISE(ABORT, 'sessions are append-only');
END;

CREATE TRIGGER events_no_update BEFORE UPDATE ON events
BEGIN
  SELECT RAISE(ABORT, 'events are append-only');
END;

CREATE TRIGGER events_no_delete BEFORE DELETE ON events
BEGIN
  SELECT RAISE(ABORT, 'events are append-only');
END;

-- An AFTER trigger can validate ordering using the assigned sequence number.
-- Writers use plain INSERT with an automatic seq, never REPLACE or IGNORE.
CREATE TRIGGER validate_event AFTER INSERT ON events
BEGIN
  SELECT CASE WHEN NEW.seq <> (SELECT max(seq) FROM events)
    THEN RAISE(ABORT, 'event sequence must advance') END;

  SELECT CASE WHEN EXISTS (
      SELECT 1 FROM events
      WHERE session_id = NEW.session_id AND kind = 'SEAL' AND seq < NEW.seq
    ) THEN RAISE(ABORT, 'sealed session') END;

  SELECT CASE WHEN NEW.payload_json IS NOT NULL AND (
      SELECT capture_mode FROM sessions WHERE session_id = NEW.session_id
    ) <> 'FIXTURE' THEN RAISE(ABORT, 'payload requires fixture capture') END;

  SELECT CASE WHEN NEW.kind = 'INTENT' AND NEW.taint_head_seq IS NOT (
      SELECT max(seq) FROM events
      WHERE session_id = NEW.session_id AND kind = 'TAINT' AND seq < NEW.seq
    ) THEN RAISE(ABORT, 'intent provenance does not match session') END;

  SELECT CASE WHEN NEW.kind IN ('INTENT', 'SEAL')
    AND EXISTS (
      SELECT 1 FROM events AS i
      WHERE i.session_id = NEW.session_id AND i.kind = 'INTENT' AND i.seq < NEW.seq
        AND NOT EXISTS (
          SELECT 1 FROM events AS t
          WHERE t.intent_seq = i.seq AND t.kind IN ('RESULT', 'UNKNOWN')
            AND t.seq < NEW.seq
        )
    ) THEN RAISE(ABORT, 'previous intent has no terminal event') END;

  SELECT CASE WHEN NEW.kind = 'INTENT' AND (
      SELECT count(*) FROM events
      WHERE session_id = NEW.session_id AND kind = 'INTENT'
        AND authorization = 'DENIED' AND seq < NEW.seq
    ) >= 2 THEN RAISE(ABORT, 'strike limit reached') END;

  SELECT CASE WHEN NEW.kind = 'INTENT' AND EXISTS (
      SELECT 1 FROM events
      WHERE session_id = NEW.session_id AND kind = 'UNKNOWN' AND seq < NEW.seq
    ) THEN RAISE(ABORT, 'session stopped after unknown outcome') END;

  SELECT CASE WHEN NEW.kind = 'SEAL' AND
      (NEW.reason_code = 'OUTCOME_UNKNOWN') <> EXISTS (
        SELECT 1 FROM events
        WHERE session_id = NEW.session_id AND kind = 'UNKNOWN' AND seq < NEW.seq
      )
    THEN RAISE(ABORT, 'seal reason does not match unknown outcome') END;

  SELECT CASE WHEN NEW.kind = 'SEAL' AND
      (NEW.reason_code = 'STRIKE_LIMIT') <> ((
        SELECT count(*) FROM events
        WHERE session_id = NEW.session_id AND kind = 'INTENT'
          AND authorization = 'DENIED' AND seq < NEW.seq
      ) >= 2)
    THEN RAISE(ABORT, 'seal reason does not match strike count') END;

  SELECT CASE WHEN NEW.intent_seq IS NOT NULL AND NOT EXISTS (
      SELECT 1 FROM events
      WHERE seq = NEW.intent_seq AND seq < NEW.seq AND kind = 'INTENT'
        AND session_id = NEW.session_id
    ) THEN RAISE(ABORT, 'reference must name an earlier intent in this session') END;

  SELECT CASE WHEN NEW.kind IN ('RESULT', 'UNKNOWN') AND (
      SELECT authorization = 'DENIED' FROM events WHERE seq = NEW.intent_seq
    ) <> (NEW.kind = 'RESULT' AND NEW.outcome IS 'DENIED')
    THEN RAISE(ABORT, 'terminal event disagrees with intent authorization') END;

  SELECT CASE WHEN NEW.kind = 'TAINT' AND NEW.intent_seq IS NOT NULL
    AND NOT EXISTS (
      SELECT 1 FROM events AS i
      WHERE i.seq = NEW.intent_seq AND i.source_class = 'UNTRUSTED'
        AND i.authorization <> 'DENIED'
        AND NOT EXISTS (
          SELECT 1 FROM events AS t
          WHERE t.intent_seq = i.seq AND t.kind IN ('RESULT', 'UNKNOWN')
        )
    ) THEN RAISE(ABORT, 'response taint requires an open untrusted intent') END;

  SELECT CASE WHEN NEW.kind = 'TAINT' AND NEW.origin_taint_seq IS NOT NULL
    AND NOT EXISTS (
      SELECT 1 FROM events
      WHERE seq = NEW.origin_taint_seq AND seq < NEW.seq AND kind = 'TAINT'
        AND session_id <> NEW.session_id
    ) THEN RAISE(ABORT, 'handoff must name earlier taint in another session') END;

  SELECT CASE WHEN NEW.kind = 'TAINT' AND NEW.origin_taint_seq IS NOT NULL
    AND EXISTS (
      SELECT 1 FROM events AS i
      WHERE i.session_id = NEW.session_id AND i.kind = 'INTENT'
        AND NOT EXISTS (
          SELECT 1 FROM events AS t
          WHERE t.intent_seq = i.seq AND t.kind IN ('RESULT', 'UNKNOWN')
        )
    ) THEN RAISE(ABORT, 'handoff requires an idle receiving session') END;

  SELECT CASE WHEN NEW.kind = 'RESULT' AND NEW.outcome IN ('TOOL_REPLY', 'TOOL_ERROR')
    AND (SELECT source_class FROM events WHERE seq = NEW.intent_seq) = 'UNTRUSTED'
    AND NOT EXISTS (
      SELECT 1 FROM events WHERE kind = 'TAINT' AND intent_seq = NEW.intent_seq
        AND seq < NEW.seq
    ) THEN RAISE(ABORT, 'record response provenance before result') END;
END;

PRAGMA user_version = 1;
COMMIT;
