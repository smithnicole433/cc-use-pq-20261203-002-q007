import { MEDIA_TYPES, matchesMedia, ZERO } from '../wire/envelope.js';
import { canonical, demand, distinct, hashText, instant, label, member, sha, shape, text } from '../wire/value.js';

export const BASELINE_RULE_VERSION = 1;

export function isoTime(ms) {
  return new Date(ms).toISOString();
}

export function ruleRef(route, version) {
  return `${route}#v${version}`;
}

export function ruleFingerprint(route, version, mediaTypes, effectiveAtIso) {
  return sha(canonical({
    route,
    version,
    mediaTypes: [...mediaTypes].sort(),
    effectiveAt: effectiveAtIso
  }));
}

function mapRule(row) {
  return {
    route: row.route,
    version: row.version,
    ruleRef: row.rule_ref,
    digest: row.digest,
    mediaTypes: JSON.parse(row.media_types_json),
    effectiveAt: isoTime(row.effective_at),
    registeredAt: isoTime(row.registered_at),
    origin: row.origin,
    noticeId: row.notice_id ?? null,
    operator: row.operator ?? null,
    reason: row.reason ?? null
  };
}

export function listRuleVersions(db, routeKey) {
  return db.all('SELECT * FROM policy_versions WHERE route=? ORDER BY version', routeKey).map(mapRule);
}

export function activeRuleAt(db, routeKey, atMs) {
  const row = db.one(
    'SELECT * FROM policy_versions WHERE route=? AND effective_at<=? ORDER BY version DESC LIMIT 1',
    routeKey, atMs);
  demand(row, 'policy_missing', '路由缺少已登记的基线规则', 500);
  return mapRule(row);
}

function mapNotice(row) {
  return {
    noticeId: row.notice_id,
    route: row.route,
    withdrawMedia: JSON.parse(row.withdraw_media_json),
    effectiveAt: isoTime(row.effective_at),
    registeredAt: isoTime(row.registered_at),
    operator: row.operator,
    reason: row.reason,
    credentialIndex: row.credential_idx
  };
}

export function listNotices(db, routeKey) {
  return db.all('SELECT * FROM policy_notices WHERE route=? ORDER BY registered_at, notice_id', routeKey).map(mapNotice);
}

function mapPromise(row, atMs) {
  let status = 'valid';
  if (atMs < row.valid_from) {
    status = 'scheduled';
  } else if (atMs >= row.valid_until) {
    status = 'expired';
  }
  return {
    promiseId: row.promise_id,
    route: row.route,
    itemId: row.item_id,
    digest: row.message_digest,
    mediaType: row.media_type,
    validFrom: isoTime(row.valid_from),
    validUntil: isoTime(row.valid_until),
    registeredAt: isoTime(row.registered_at),
    usedAt: row.used_at ? isoTime(row.used_at) : null,
    status,
    operator: row.operator,
    reason: row.reason,
    credentialIndex: row.credential_idx
  };
}

export function listPromises(db, routeKey, atMs) {
  return db.all('SELECT * FROM acceptance_promises WHERE route=? ORDER BY registered_at, promise_id', routeKey)
    .map(row => mapPromise(row, atMs));
}

function findValidPromise(db, routeKey, itemId, digest, mediaType, atMs) {
  const row = db.one(`SELECT * FROM acceptance_promises
    WHERE route=? AND item_id=? AND message_digest=? AND media_type=?`,
  routeKey, itemId, digest, mediaType);
  if (!row || atMs < row.valid_from || atMs >= row.valid_until) {
    return null;
  }
  return mapPromise(row, atMs);
}

function appendCredential(db, seal, kind, refId, routeKey, statement, atIso) {
  const last = db.one('SELECT idx,digest FROM policy_credentials ORDER BY idx DESC LIMIT 1');
  const index = (last?.idx ?? 0) + 1;
  const previous = last?.digest ?? ZERO;
  const base = { index, sealId: seal.id, previous, statement };
  const bytes = Buffer.from(canonical(base));
  const digest = sha(bytes);
  const signature = seal.sign(bytes);
  db.run(`INSERT INTO policy_credentials
    (idx,kind,ref_id,route,at,previous,digest,body_json,signature,seal)
    VALUES (?,?,?,?,?,?,?,?,?,?)`,
  index, kind, refId, routeKey, atIso, previous, digest, JSON.stringify(statement), signature.toString('base64'), seal.id);
  return { ...base, digest, signature: signature.toString('base64') };
}

function normalizeOperator(raw) {
  return label(raw, '经办人或登记人');
}

export function normalizeNoticeInput(raw, nowMs) {
  shape(raw, ['id', 'withdrawMedia', 'effectiveAt', 'operator', 'reason']);
  const id = label(raw.id, '公告编号');
  const withdrawMedia = distinct(raw.withdrawMedia, '停止媒介', type => {
    demand(MEDIA_TYPES.includes(type), 'unknown_media', '公告中含未知媒体类型');
    return type;
  }, MEDIA_TYPES.length).sort();
  const effectiveAt = instant(raw.effectiveAt, '公告生效时间');
  const operator = normalizeOperator(raw.operator);
  const reason = text(raw.reason, '公告说明', 400);
  return { id, withdrawMedia, effectiveAt, operator, reason };
}

export function normalizeRuleInput(raw, nowMs) {
  shape(raw, ['mediaTypes'], ['effectiveAt', 'operator', 'reason', 'noticeId']);
  const mediaTypes = distinct(raw.mediaTypes, '允许媒体类型', type => {
    demand(MEDIA_TYPES.includes(type), 'unknown_media', '规则中含未知媒体类型');
    return type;
  }, MEDIA_TYPES.length).sort();
  demand(mediaTypes.length > 0, 'bad_rule', '规则至少保留一种媒体类型');
  const effectiveAt = raw.effectiveAt === undefined ? nowMs : instant(raw.effectiveAt, '规则生效时间');
  const operator = raw.operator === undefined ? 'policy-officer' : normalizeOperator(raw.operator);
  const reason = raw.reason === undefined ? '通过网关登记的路由准入规则' : text(raw.reason, '规则说明', 400);
  const noticeId = raw.noticeId === undefined ? null : label(raw.noticeId, '关联公告编号');
  return { mediaTypes, effectiveAt, operator, reason, noticeId };
}

export function normalizePromiseInput(raw, nowMs) {
  shape(raw, ['id', 'itemId', 'digest', 'mediaType', 'validUntil', 'operator', 'reason'], ['validFrom']);
  const id = label(raw.id, '承诺编号');
  const itemId = label(raw.itemId, '材料编号');
  const digest = hashText(raw.digest, '签发摘要');
  const mediaType = member(raw.mediaType, '承诺媒介', MEDIA_TYPES);
  const validUntil = instant(raw.validUntil, '承诺截止时间');
  const validFrom = raw.validFrom === undefined ? nowMs : instant(raw.validFrom, '承诺起算时间');
  demand(validFrom < validUntil, 'promise_window', '承诺有效期的起算须早于截止');
  const operator = normalizeOperator(raw.operator);
  const reason = text(raw.reason, '承诺说明', 400);
  return { id, itemId, digest, mediaType, validFrom, validUntil, operator, reason };
}

export function registerNotice(db, seal, routeKey, raw, atIso) {
  const atMs = instant(atIso, '登记时间');
  const input = normalizeNoticeInput(raw, atMs);
  return db.write(() => {
    demand(!db.one('SELECT notice_id FROM policy_notices WHERE notice_id=?', input.id),
      'notice_exists', '公告编号已登记，公告不可覆盖', 409);
    const statement = {
      kind: 'policy_notice',
      noticeId: input.id,
      route: routeKey,
      withdrawMedia: input.withdrawMedia,
      effectiveAt: isoTime(input.effectiveAt),
      registeredAt: atIso,
      operator: input.operator,
      reason: input.reason
    };
    const proof = appendCredential(db, seal, 'notice', input.id, routeKey, statement, atIso);
    db.run(`INSERT INTO policy_notices
      (notice_id,route,withdraw_media_json,effective_at,registered_at,operator,reason,credential_idx)
      VALUES (?,?,?,?,?,?,?,?)`,
    input.id, routeKey, JSON.stringify(input.withdrawMedia), input.effectiveAt, atMs,
    input.operator, input.reason, proof.index);
    return { notice: { ...statement, credentialIndex: proof.index }, proof };
  });
}

export function registerRuleVersion(db, seal, routeKey, raw, atIso) {
  const atMs = instant(atIso, '登记时间');
  const input = normalizeRuleInput(raw, atMs);
  return db.write(() => {
    if (input.noticeId) {
      const notice = db.one('SELECT notice_id FROM policy_notices WHERE notice_id=? AND route=?',
        input.noticeId, routeKey);
      demand(notice, 'notice_unknown', '关联公告不存在或不属于该传输流', 404);
    }
    const last = db.one('SELECT COALESCE(MAX(version),0) AS version FROM policy_versions WHERE route=?', routeKey);
    const version = last.version + 1;
    const ruleRefValue = ruleRef(routeKey, version);
    const effectiveAtIso = isoTime(input.effectiveAt);
    const digest = ruleFingerprint(routeKey, version, input.mediaTypes, effectiveAtIso);
    const statement = {
      kind: 'policy_rule',
      route: routeKey,
      version,
      ruleRef: ruleRefValue,
      digest,
      mediaTypes: input.mediaTypes,
      effectiveAt: effectiveAtIso,
      registeredAt: atIso,
      origin: 'registered',
      noticeId: input.noticeId,
      operator: input.operator,
      reason: input.reason
    };
    const proof = appendCredential(db, seal, 'rule', ruleRefValue, routeKey, statement, atIso);
    db.run(`INSERT INTO policy_versions
      (route,version,rule_ref,media_types_json,effective_at,registered_at,origin,notice_id,operator,reason,digest)
      VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
    routeKey, version, ruleRefValue, JSON.stringify(input.mediaTypes), input.effectiveAt, atMs,
    'registered', input.noticeId, input.operator, input.reason, digest);
    return {
      rule: mapRule(db.one('SELECT * FROM policy_versions WHERE route=? AND version=?', routeKey, version)),
      proof,
      current: activeRuleAt(db, routeKey, atMs)
    };
  });
}

export function registerPromise(db, seal, routeKey, raw, atIso) {
  const atMs = instant(atIso, '登记时间');
  const input = normalizePromiseInput(raw, atMs);
  return db.write(() => {
    demand(!db.one('SELECT promise_id FROM acceptance_promises WHERE promise_id=?', input.id),
      'promise_exists', '承诺编号已登记，承诺不可覆盖', 409);
    demand(!db.one('SELECT promise_id FROM acceptance_promises WHERE route=? AND item_id=? AND message_digest=?',
      routeKey, input.itemId, input.digest),
      'promise_exists', '该签发件已有一份绑定摘要的限时承诺', 409);
    const statement = {
      kind: 'acceptance_promise',
      promiseId: input.id,
      route: routeKey,
      itemId: input.itemId,
      digest: input.digest,
      mediaType: input.mediaType,
      validFrom: isoTime(input.validFrom),
      validUntil: isoTime(input.validUntil),
      registeredAt: atIso,
      operator: input.operator,
      reason: input.reason
    };
    const proof = appendCredential(db, seal, 'promise', input.id, routeKey, statement, atIso);
    db.run(`INSERT INTO acceptance_promises
      (promise_id,route,item_id,message_digest,media_type,valid_from,valid_until,registered_at,operator,reason,credential_idx)
      VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
    input.id, routeKey, input.itemId, input.digest, input.mediaType, input.validFrom, input.validUntil,
    atMs, input.operator, input.reason, proof.index);
    return {
      promise: mapPromise(db.one('SELECT * FROM acceptance_promises WHERE promise_id=?', input.id), atMs),
      proof
    };
  });
}

function explainLines(evaluation) {
  const lines = [];
  const rule = evaluation.rule;
  if (evaluation.mediaAllowedByRule) {
    lines.push(`规则 ${rule.ruleRef} 的允许列表包含 ${evaluation.mediaType}`);
  } else if (evaluation.commitment) {
    lines.push(`规则 ${rule.ruleRef} 已不允许 ${evaluation.mediaType}，但承诺 ${evaluation.commitment.promiseId} 绑定本签发摘要且在有效期内（${evaluation.commitment.validFrom} 至 ${evaluation.commitment.validUntil}），按承诺接收`);
  } else {
    lines.push(`规则 ${rule.ruleRef}（${rule.effectiveAt} 生效）的允许列表不含 ${evaluation.mediaType}，且无有效限时承诺`);
  }
  if (evaluation.reasons.includes('media_mismatch')) {
    lines.push('材料正文的基本格式标记与声明媒体类型不符');
  }
  if (evaluation.reasons.includes('local_review')) {
    lines.push('来件带 review-required 标记，须经经办人复核');
  }
  if (evaluation.reasons.includes('payload_digest')) {
    lines.push('材料正文与签发摘要不一致');
  }
  return lines;
}

export function evaluatePolicy(db, routeKey, claims, messageDigest, body, atMs) {
  const rule = activeRuleAt(db, routeKey, atMs);
  const reasons = [];
  const mediaType = claims.mediaType;
  const mediaAllowedByRule = rule.mediaTypes.includes(mediaType);
  const commitment = mediaAllowedByRule
    ? null
    : findValidPromise(db, routeKey, claims.id, messageDigest, mediaType, atMs);
  if (body && sha(body) !== claims.payloadDigest) {
    reasons.push('payload_digest');
  }
  if (!mediaAllowedByRule && !commitment) {
    reasons.push('unapproved_media');
  }
  if (body && !matchesMedia(mediaType, body)) {
    reasons.push('media_mismatch');
  }
  if (claims.handling === 'review-required') {
    reasons.push('local_review');
  }
  const hard = reasons.some(code => code === 'unapproved_media' || code === 'media_mismatch' || code === 'payload_digest');
  const evaluation = {
    at: isoTime(atMs),
    rule: {
      version: rule.version,
      ruleRef: rule.ruleRef,
      digest: rule.digest,
      mediaTypes: rule.mediaTypes,
      effectiveAt: rule.effectiveAt,
      origin: rule.origin
    },
    mediaType,
    mediaAllowedByRule,
    commitment: commitment ? {
      promiseId: commitment.promiseId,
      itemId: commitment.itemId,
      validFrom: commitment.validFrom,
      validUntil: commitment.validUntil,
      operator: commitment.operator,
      reason: commitment.reason,
      credentialIndex: commitment.credentialIndex
    } : null,
    reasons,
    decision: reasons.length === 0 ? 'admit' : hard ? 'security_hold' : 'manual_review',
    explanation: []
  };
  evaluation.explanation = explainLines(evaluation);
  return evaluation;
}

export function policyView(db, routeKey, atMs) {
  return {
    generatedAt: isoTime(atMs),
    route: routeKey,
    current: activeRuleAt(db, routeKey, atMs),
    versions: listRuleVersions(db, routeKey),
    notices: listNotices(db, routeKey),
    promises: listPromises(db, routeKey, atMs)
  };
}

export function policyOverview(db, trust, atMs) {
  return {
    generatedAt: isoTime(atMs),
    routes: trust.routes().map(line => ({
      key: line.key,
      from: line.from,
      stream: line.stream,
      maxAhead: line.maxAhead,
      baselineMediaTypes: [...line.mediaTypes],
      current: activeRuleAt(db, line.key, atMs)
    }))
  };
}
