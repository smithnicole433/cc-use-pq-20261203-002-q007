import { DatabaseSync } from 'node:sqlite';
import { canonical, demand, Refusal, sha } from '../wire/value.js';

const POLICY_TABLES = `
CREATE TABLE policy_versions (
  route TEXT NOT NULL,
  version INTEGER NOT NULL,
  rule_ref TEXT NOT NULL UNIQUE,
  media_types_json TEXT NOT NULL,
  effective_at INTEGER NOT NULL,
  registered_at INTEGER NOT NULL,
  origin TEXT NOT NULL CHECK (origin IN ('baseline','registered')),
  notice_id TEXT,
  operator TEXT,
  reason TEXT,
  digest TEXT NOT NULL,
  PRIMARY KEY (route, version)
) STRICT;

CREATE TABLE policy_notices (
  notice_id TEXT PRIMARY KEY,
  route TEXT NOT NULL,
  withdraw_media_json TEXT NOT NULL,
  effective_at INTEGER NOT NULL,
  registered_at INTEGER NOT NULL,
  operator TEXT NOT NULL,
  reason TEXT NOT NULL,
  credential_idx INTEGER NOT NULL UNIQUE
) STRICT;

CREATE TABLE acceptance_promises (
  promise_id TEXT PRIMARY KEY,
  route TEXT NOT NULL,
  item_id TEXT NOT NULL,
  message_digest TEXT NOT NULL,
  media_type TEXT NOT NULL,
  valid_from INTEGER NOT NULL,
  valid_until INTEGER NOT NULL,
  registered_at INTEGER NOT NULL,
  used_at INTEGER,
  operator TEXT NOT NULL,
  reason TEXT NOT NULL,
  credential_idx INTEGER NOT NULL UNIQUE,
  UNIQUE (route, item_id, message_digest)
) STRICT;

CREATE TABLE policy_credentials (
  idx INTEGER PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('rule','notice','promise')),
  ref_id TEXT NOT NULL,
  route TEXT NOT NULL,
  at TEXT NOT NULL,
  previous TEXT NOT NULL,
  digest TEXT NOT NULL UNIQUE,
  body_json TEXT NOT NULL,
  signature TEXT NOT NULL,
  seal TEXT NOT NULL
) STRICT;
`;

const SCHEMA = `
CREATE TABLE bindings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  fingerprint TEXT NOT NULL
) STRICT;

CREATE TABLE streams (
  route TEXT PRIMARY KEY,
  durable_seq INTEGER NOT NULL DEFAULT 0,
  durable_digest TEXT NOT NULL,
  frozen INTEGER NOT NULL DEFAULT 0 CHECK (frozen IN (0,1)),
  freeze_evidence TEXT,
  CHECK ((frozen = 1) = (freeze_evidence IS NOT NULL))
) STRICT;

CREATE TABLE packets (
  route TEXT NOT NULL REFERENCES streams(route),
  id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  digest TEXT NOT NULL,
  prior TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('buffered','held','released','denied')),
  claim_json TEXT NOT NULL,
  signature TEXT NOT NULL,
  pin TEXT NOT NULL,
  first_seen TEXT NOT NULL,
  body BLOB NOT NULL,
  holds_json TEXT NOT NULL,
  release_order INTEGER,
  rule_version INTEGER,
  rule_ref TEXT,
  rule_digest TEXT,
  policy_json TEXT,
  PRIMARY KEY (route, seq),
  UNIQUE (route, id),
  UNIQUE (release_order)
) STRICT;
CREATE INDEX packet_by_state ON packets(route, state, seq);

CREATE TABLE signed_receipts (
  idx INTEGER PRIMARY KEY,
  route TEXT NOT NULL REFERENCES streams(route),
  seq INTEGER NOT NULL,
  id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('buffered','held','released','denied','frozen')),
  at TEXT NOT NULL,
  prior TEXT NOT NULL,
  digest TEXT NOT NULL UNIQUE,
  body_json TEXT NOT NULL,
  signature TEXT NOT NULL,
  seal TEXT NOT NULL
) STRICT;
CREATE INDEX receipts_by_packet ON signed_receipts(route, id, idx);

${POLICY_TABLES}
`;

const MIGRATE_V1_TO_V2 = `
${POLICY_TABLES}
ALTER TABLE packets ADD COLUMN rule_version INTEGER;
ALTER TABLE packets ADD COLUMN rule_ref TEXT;
ALTER TABLE packets ADD COLUMN rule_digest TEXT;
ALTER TABLE packets ADD COLUMN policy_json TEXT;
`;

function seedBaselineRules(sqlite, trust) {
  const now = Date.now();
  const insert = sqlite.prepare(`INSERT OR IGNORE INTO policy_versions
    (route, version, rule_ref, media_types_json, effective_at, registered_at, origin, notice_id, operator, reason, digest)
    VALUES (?, 1, ?, ?, 0, ?, 'baseline', NULL, 'trust-config', ?, ?)`);
  for (const line of trust.routes()) {
    const ruleRef = `${line.key}#v1`;
    const content = { route: line.key, version: 1, mediaTypes: [...line.mediaTypes].sort(), effectiveAt: '1970-01-01T00:00:00.000Z' };
    const digest = sha(canonical(content));
    insert.run(line.key, ruleRef, JSON.stringify(content.mediaTypes), now,
      '首次绑定的信任目录路由允许列表（基线规则 v1）', digest);
  }
}

export function connect(file, trust) {
  const fingerprint = typeof trust === 'string' ? trust : trust.fingerprint;
  const sqlite = new DatabaseSync(file);
  try {
    sqlite.exec('PRAGMA busy_timeout=4000; PRAGMA foreign_keys=ON;');
    sqlite.exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; BEGIN IMMEDIATE;');
    const version = sqlite.prepare('PRAGMA user_version').get().user_version;
    demand(version === 0 || version === 1 || version === 2, 'unsupported_store', '不支持的传输库版本', 500);
    if (version === 0) {
      sqlite.exec(SCHEMA);
      sqlite.prepare('INSERT INTO bindings(id,fingerprint) VALUES(1,?)').run(fingerprint);
      sqlite.exec('PRAGMA user_version=2');
      if (typeof trust !== 'string') {
        seedBaselineRules(sqlite, trust);
      }
    } else if (version === 1) {
      sqlite.exec(MIGRATE_V1_TO_V2);
      sqlite.exec('PRAGMA user_version=2');
      if (typeof trust !== 'string') {
        seedBaselineRules(sqlite, trust);
      }
    }
    const binding = sqlite.prepare('SELECT fingerprint FROM bindings WHERE id=1').get();
    demand(binding?.fingerprint === fingerprint, 'trust_binding_changed',
      '信任目录已变化，不能在已有传输库上静默替换', 409);
    sqlite.exec('COMMIT');
  } catch (error) {
    sqlite.close();
    throw error;
  }

  const cache = new Map();
  function statement(sql) {
    if (!cache.has(sql)) {
      cache.set(sql, sqlite.prepare(sql));
    }
    return cache.get(sql);
  }

  function transaction(begin, execute) {
    let active = false;
    try {
      sqlite.exec(begin);
      active = true;
      const result = execute();
      sqlite.exec('COMMIT');
      return result;
    } catch (error) {
      if (active) {
        sqlite.exec('ROLLBACK');
      }
      if (error.errcode === 5 || error.errcode === 517) {
        throw new Refusal('ledger_busy', 503, '传输库忙，可原样重试');
      }
      throw error;
    }
  }

  return {
    one(sql, ...params) {
      return statement(sql).get(...params);
    },
    all(sql, ...params) {
      return statement(sql).all(...params);
    },
    run(sql, ...params) {
      return statement(sql).run(...params);
    },
    write(execute) {
      return transaction('BEGIN IMMEDIATE', execute);
    },
    read(execute) {
      return transaction('BEGIN', execute);
    },
    close() {
      sqlite.close();
    }
  };
}
