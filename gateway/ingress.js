import { packet } from '../wire/envelope.js';
import { demand, hashText, instant, label, member, Refusal, shape, sha, text } from '../wire/value.js';
import { advance, appendPacket, freeze, getAt, getId, getPacketBody, markPromiseUsed, setDisposition, stream, updatePolicySnapshot } from '../ledger/state.js';
import { dispositionFor, lastFor, signReceipt } from '../ledger/receipt.js';
import { evaluatePolicy } from '../ledger/policy.js';

function authenticatedFact(item) {
  return { digest: item.digest, claim: item.claims, signature: item.signature, pin: item.pin };
}

function freezeAt(db, seal, item, kind, at, facts) {
  const evidence = { kind, at, facts };
  freeze(db, item.route, evidence);
  return signReceipt(db, seal, item, 'frozen', at, evidence);
}

function bufferedDisposition(db, seal, item, at, evaluation) {
  return signReceipt(db, seal, item, 'buffered', at, { firstSeen: item.firstSeen, policy: evaluation });
}

function release(db, seal, current, item, at, detail) {
  const proof = signReceipt(db, seal, item, 'released', at, detail);
  setDisposition(db, item, 'released', proof.index);
  advance(db, current, item);
  return proof;
}

export function drain(db, seal, route, at) {
  const atMs = instant(at, '排空时间');
  let current = stream(db, route);
  while (current && !current.frozen) {
    const next = getAt(db, route, current.sequence + 1);
    if (!next || next.state !== 'buffered') {
      return;
    }
    if (next.prior !== current.digest) {
      freezeAt(db, seal, next, 'chain_disagreement', at, {
        expectedPredecessor: current.digest,
        proposed: authenticatedFact(next)
      });
      return;
    }
    const body = getPacketBody(db, route, next.id);
    const evaluation = evaluatePolicy(db, route, next.claims, next.digest, body, atMs);
    updatePolicySnapshot(db, next, evaluation);
    if (evaluation.reasons.length > 0) {
      setDisposition(db, next, 'held');
      signReceipt(db, seal, next, 'held', at, { reasons: evaluation.reasons, policy: evaluation });
      return;
    }
    const detail = { source: 'policy', verifiedAt: next.firstSeen, policy: evaluation };
    const proof = release(db, seal, current, next, at, detail);
    if (evaluation.commitment) {
      markPromiseUsed(db, evaluation.commitment.promiseId, atMs);
    }
    current = stream(db, route);
  }
}

function findConflict(db, envelope, route) {
  const priorId = getId(db, route, envelope.claims.id);
  const priorSequence = getAt(db, route, envelope.claims.seq);
  return [priorId, priorSequence].filter(record => record && record.digest !== envelope.digest);
}

function response(db, route, id, replayed = false) {
  const current = stream(db, route);
  const outcome = dispositionFor(db, route, id);
  const last = lastFor(db, route, id);
  return {
    receipt: outcome,
    alert: last?.statement.kind === 'frozen' ? last : null,
    watermark: current.sequence,
    frozen: current.frozen,
    replayed
  };
}

export function receive(db, trust, seal, pin, body, at) {
  const atMs = instant(at, '接收时间');
  const peer = trust.fromCertificate(hashText(pin, 'TLS 指纹'));
  const envelope = packet(body);
  const route = trust.authenticate(peer, envelope);
  demand(sha(envelope.bytes) === envelope.claims.payloadDigest, 'payload_integrity', '材料正文与其签发摘要不一致', 422);
  const { claims } = envelope;
  return db.write(() => {
    const exact = getId(db, route.key, claims.id);
    if (exact?.digest === envelope.digest) {
      return response(db, route.key, claims.id, true);
    }
    trust.requireFresh(envelope, at);
    const current = stream(db, route.key, true);
    demand(!current.frozen, 'stream_frozen', '该传输流已保全，待安全复核', 409);
    const conflicting = findConflict(db, envelope, route.key);
    if (conflicting.length) {
      const item = { ...envelope, route: route.key, id: claims.id, sequence: claims.seq, pin };
      const originals = [...new Map(conflicting.map(record => [record.digest, record])).values()];
      const alert = freezeAt(db, seal, item, 'signed_conflict', at, {
        proposed: authenticatedFact(item),
        originals: originals.map(authenticatedFact)
      });
      return { receipt: null, alert, watermark: current.sequence, frozen: true, replayed: false };
    }
    demand(claims.seq > current.sequence && claims.seq <= current.sequence + route.maxAhead,
      'window_exceeded', '来件序号超出安全暂存窗口', 409);
    const evaluation = evaluatePolicy(db, route.key, claims, envelope.digest, envelope.bytes, atMs);
    const item = appendPacket(db, route.key, envelope, at, pin, evaluation);
    if (item.sequence > current.sequence + 1) {
      bufferedDisposition(db, seal, item, at, evaluation);
    }
    drain(db, seal, route.key, at);
    return response(db, route.key, item.id);
  });
}

export function readReceipt(db, trust, pin, streamId, itemId) {
  const peer = trust.fromCertificate(hashText(pin, 'TLS 指纹'));
  const route = trust.route(peer, label(streamId, '传输流')).key;
  return db.read(() => {
    const id = label(itemId, '材料编号');
    const latest = lastFor(db, route, id);
    demand(latest, 'receipt_absent', '未找到本发送站的来件回执', 404);
    return response(db, route, id);
  });
}

function policyStaleError(item, evaluation) {
  const changed = evaluation.rule.version !== (item.ruleVersion ?? 1);
  const code = changed ? 'review_policy_stale' : 'hard_hold';
  const message = changed
    ? `该处置依据的规则版本 ${item.ruleRef ?? `#v${item.ruleVersion ?? 1}`} 已被 ${evaluation.rule.ruleRef} 取代，本次提交在当前规则下不能成立`
    : '协议或媒介校验拦截的来件不能放行';
  return new Refusal(code, 409, message, {
    route: item.route,
    item: { id: item.id, sequence: item.sequence, recordedRule: item.ruleRef ?? null },
    requestedDecision: 'release',
    policy: evaluation
  });
}

export function reviewHeld(db, trust, seal, source, streamId, raw, at) {
  const route = trust.route(label(source, '来源站'), label(streamId, '传输流')).key;
  const atMs = instant(at, '复核时间');
  shape(raw, ['id', 'digest', 'decision', 'operator', 'reason']);
  const id = label(raw.id, '材料编号');
  const digest = hashText(raw.digest, '来件摘要');
  const decision = member(raw.decision, '处置决定', ['release', 'deny']);
  const operator = label(raw.operator, '本地经办人');
  const reason = text(raw.reason, '经办说明', 400);
  return db.write(() => {
    const current = stream(db, route);
    const item = getId(db, route, id);
    demand(item && item.digest === digest, 'review_stale', '待复核材料或摘要已变化', 409);
    const previous = dispositionFor(db, route, id);
    if ((item.state === 'released' || item.state === 'denied') && previous?.statement.detail.operator === operator
        && previous.statement.detail.reason === reason && previous.statement.detail.decision === decision) {
      return { ...response(db, route, id, true), reviewed: previous };
    }
    demand(current && !current.frozen && item.state === 'held' && item.sequence === current.sequence + 1,
      'review_stale', '当前状态无法按本次复核提交', 409);
    const body = getPacketBody(db, route, id);
    const evaluation = evaluatePolicy(db, route, item.claims, item.digest, body, atMs);
    updatePolicySnapshot(db, item, evaluation);
    const detail = { decision, operator, reason, priorHold: item.holds, policy: evaluation };
    let reviewed;
    if (decision === 'release') {
      const hardReasons = evaluation.reasons.filter(code => code !== 'local_review');
      if (hardReasons.length > 0) {
        throw policyStaleError(item, evaluation);
      }
      reviewed = release(db, seal, current, item, at, detail);
      if (evaluation.commitment) {
        markPromiseUsed(db, evaluation.commitment.promiseId, atMs);
      }
    } else {
      reviewed = signReceipt(db, seal, item, 'denied', at, detail);
      setDisposition(db, item, 'denied');
      advance(db, current, item);
    }
    drain(db, seal, route, at);
    return { ...response(db, route, id), reviewed };
  });
}
