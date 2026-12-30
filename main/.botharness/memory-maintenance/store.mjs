import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import { createRequest, validateRequest, idempotencyKey } from './request.mjs';
import { assertTransitionPermit } from './capability.mjs';

const stateMachine = JSON.parse(readFileSync(new URL('./state-machine.json', import.meta.url), 'utf8'));

export function createRequestStore({ dbPath }) {
  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS requests (
      request_id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE,
      status TEXT NOT NULL, request_json TEXT NOT NULL,
      created_at TEXT NOT NULL, updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS status_history (
      history_id INTEGER PRIMARY KEY AUTOINCREMENT, request_id TEXT NOT NULL,
      from_status TEXT, to_status TEXT NOT NULL, at TEXT NOT NULL,
      actor TEXT NOT NULL, detail_json TEXT NOT NULL,
      FOREIGN KEY(request_id) REFERENCES requests(request_id)
    );
    CREATE TRIGGER IF NOT EXISTS status_history_no_update BEFORE UPDATE ON status_history BEGIN
      SELECT RAISE(ABORT, 'append-only status_history'); END;
    CREATE TRIGGER IF NOT EXISTS status_history_no_delete BEFORE DELETE ON status_history BEGIN
      SELECT RAISE(ABORT, 'append-only status_history'); END;
    CREATE TRIGGER IF NOT EXISTS requests_status_guard BEFORE UPDATE OF status ON requests
    WHEN NEW.status != OLD.status AND
      (SELECT to_status FROM status_history WHERE request_id=OLD.request_id ORDER BY history_id DESC LIMIT 1) != NEW.status
    BEGIN SELECT RAISE(ABORT, 'status must follow append-only history'); END;
  `);
  function getHistory(requestId) {
    return db.prepare('SELECT history_id, request_id, from_status AS "from", to_status AS "to", at, actor, detail_json FROM status_history WHERE request_id=? ORDER BY history_id')
      .all(requestId).map(row => ({ ...row, status: row.to, detail: JSON.parse(row.detail_json) }));
  }
  function getRequest(requestId) {
    const row = db.prepare('SELECT * FROM requests WHERE request_id=?').get(requestId);
    if (!row) return null;
    const last = db.prepare('SELECT to_status FROM status_history WHERE request_id=? ORDER BY history_id DESC LIMIT 1').get(requestId);
    if (!last || last.to_status !== row.status) throw new Error('request status diverges from history');
    const request_json = JSON.parse(row.request_json);
    if (request_json.status !== row.status) throw new Error('request JSON status diverges from history');
    return { ...row, request_json };
  }
  function create(input) {
    const request = createRequest(input);
    db.exec('BEGIN IMMEDIATE');
    try {
      const existing = db.prepare('SELECT request_id FROM requests WHERE idempotency_key=?')
        .get(request.idempotency_key);
      if (existing) {
        const replay = {
          request: getRequest(existing.request_id),
          history: getHistory(existing.request_id),
          replayed: true,
        };
        db.exec('COMMIT');
        return replay;
      }
      const h = request.status_history[0];
      db.prepare('INSERT INTO requests(request_id,idempotency_key,status,request_json,created_at,updated_at) VALUES(?,?,?,?,?,?)')
        .run(request.request_id, request.idempotency_key, request.status, JSON.stringify(request), request.created_at, request.created_at);
      db.prepare('INSERT INTO status_history(request_id,from_status,to_status,at,actor,detail_json) VALUES(?,?,?,?,?,?)')
        .run(request.request_id, h.from, h.to, h.at, h.actor, JSON.stringify({ reason: h.reason }));
      db.exec('COMMIT');
    } catch (e) { db.exec('ROLLBACK'); throw e; }
    return { request: getRequest(request.request_id), history: getHistory(request.request_id), replayed: false };
  }
  function transition(requestId, nextStatus, detail = {}) {
    const current = getRequest(requestId);
    if (!current) throw new Error(`unknown request: ${requestId}`);
    if (!(stateMachine.transitions[current.status] ?? []).includes(nextStatus)) throw new Error(`invalid transition: ${current.status} -> ${nextStatus}`);
    const permit = assertTransitionPermit(
      detail.authorization,
      requestId,
      current.status,
      nextStatus,
    );
    const at = new Date().toISOString();
    const event = {
      from: current.status,
      to: nextStatus,
      at,
      actor: permit.actor,
    };
    for (const key of [
      'reason',
      'lease_id',
      'fencing_token',
      'manifest_commit',
      'memory_unit_commit',
      'caused_by_request_id',
    ]) {
      if (permit[key] !== undefined && permit[key] !== null) event[key] = permit[key];
    }
    const updated = {
      ...current.request_json,
      status: nextStatus,
      verification_result: nextStatus === 'approved'
        ? permit.verification_result
        : current.request_json.verification_result,
      lease: nextStatus === 'applying' ? permit.lease : null,
      request_superseded_by: nextStatus === 'superseded'
        ? permit.caused_by_request_id
        : current.request_json.request_superseded_by ?? null,
      status_history: [...current.request_json.status_history, event],
    };
    validateRequest(updated);
    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare('INSERT INTO status_history(request_id,from_status,to_status,at,actor,detail_json) VALUES(?,?,?,?,?,?)')
        .run(requestId, current.status, nextStatus, at, permit.actor, JSON.stringify(event));
      db.prepare('UPDATE requests SET status=?,request_json=?,updated_at=? WHERE request_id=?')
        .run(nextStatus, JSON.stringify(updated), at, requestId);
      db.exec('COMMIT');
    } catch (e) { db.exec('ROLLBACK'); throw e; }
    return getRequest(requestId);
  }
  return {
    db, createRequest: create, transition, getRequest, getHistory,
    listRequests: () => db.prepare('SELECT request_id FROM requests ORDER BY created_at,request_id').all().map(row => getRequest(row.request_id)),
    close: () => db.close(),
  };
}

export { stateMachine, idempotencyKey };
