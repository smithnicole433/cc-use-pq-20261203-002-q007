import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { join } from 'node:path';
import { openGateway } from '../gateway/application.js';
import { buildTrust } from '../trust/registry.js';
import { canonical, sha } from '../wire/value.js';
import { code, enc, fixture, now, fakePins } from './setup.js';

const PDF_HEAD = '%PDF-1.4\n';
function pdfBody(label) {
  return Buffer.from(`${PDF_HEAD}% 合成局部媒介材料 ${label}\n1 0 obj << /Type /Catalog >> endobj\n`);
}

test('公告与规则版本生效后重估等待件：有效承诺放行、无承诺走拒绝，重启后复核结论确定', t => {
  const f = fixture(t);
  const pin = f.pins.factory.pin;
  const sender = f.sendStation('factory');

  const legacy = sender.stage('design', { id: 'pdf-legacy', mediaType: 'application/pdf', handling: 'routine' },
    pdfBody('已放行旧件'));
  const reviewPiece = sender.stage('design', { id: 'pdf-review', mediaType: 'application/pdf', handling: 'review-required' },
    pdfBody('旧待办'));
  const promised = sender.stage('design', { id: 'pdf-promised', mediaType: 'application/pdf', handling: 'routine' },
    pdfBody('有承诺件'));
  const waiting = sender.stage('design', { id: 'pdf-wait', mediaType: 'application/pdf', handling: 'routine' },
    pdfBody('仅暂存件'));
  const tail = sender.stage('design', { id: 'txt-tail', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('合成纯文本尾件'));
  const identity = sender.stage('identity', { id: 'id-note', mediaType: 'text/plain', handling: 'routine' },
    Buffer.from('未迁移流的说明'));

  // 迁移前：PDF 仍在 v1 允许列表；正式放行的旧件留下 v1 签收。
  const legacyOut = f.gateway.receive(pin, sender.pending('design', legacy.id));
  assert.equal(legacyOut.receipt.statement.kind, 'released');
  assert.equal(legacyOut.receipt.statement.detail.policy.rule.version, 1);
  assert.equal(f.gateway.receive(pin, sender.pending('design', reviewPiece.id)).receipt.statement.kind, 'held');
  assert.equal(f.gateway.receive(pin, sender.pending('design', waiting.id)).receipt.statement.kind, 'buffered');
  assert.equal(f.gateway.receive(pin, sender.pending('design', promised.id)).receipt.statement.kind, 'buffered');
  assert.equal(f.gateway.receive(pin, sender.pending('design', tail.id)).receipt.statement.kind, 'buffered');
  assert.equal(f.gateway.receive(pin, sender.pending('identity', identity.id)).watermark, 1);

  // 公告（未来生效）、针对已登记签发摘要的限时承诺、v2 规则（同日生效，移除 PDF）。
  const notice = f.gateway.announce('factory', 'design', {
    id: 'notice-pdf-stop',
    withdrawMedia: ['application/pdf'],
    effectiveAt: '2026-12-03T02:00:00.000Z',
    operator: 'policy-officer',
    reason: '公告到期停止接收 PDF 媒介'
  });
  assert.equal(f.gateway.verifySignature(notice.proof), true);
  const promise = f.gateway.promise('factory', 'design', {
    id: 'promise-pdf-1',
    itemId: promised.id,
    digest: promised.digest,
    mediaType: 'application/pdf',
    validFrom: now,
    validUntil: '2026-12-03T03:00:00.000Z',
    operator: 'policy-officer',
    reason: '公告生效前对个别已登记签发件的限时接收承诺'
  });
  assert.equal(f.gateway.verifySignature(promise.proof), true);
  const rule = f.gateway.registerRule('factory', 'design', {
    mediaTypes: ['text/plain'],
    effectiveAt: '2026-12-03T02:00:00.000Z',
    noticeId: 'notice-pdf-stop',
    operator: 'policy-officer',
    reason: 'v2 路由准入：仅纯文本'
  });
  assert.equal(f.gateway.verifySignature(rule.proof), true);
  assert.equal(rule.rule.version, 2);
  assert.equal(rule.current.version, 1);

  // 重启：策略全部来自持久化库，不随配置重读变化。
  f.reopen();
  const before = f.gateway.policy('factory', 'design');
  assert.deepEqual(before.versions.map(v => v.version), [1, 2]);
  assert.equal(before.current.version, 1);
  assert.equal(before.notices[0].noticeId, 'notice-pdf-stop');
  assert.equal(before.promises[0].status, 'valid');

  f.at('2026-12-03T02:00:00.000Z');

  // 审核员提交旧的 release 决定：系统明确告知该决定在 v2 下已失效。
  const staleRelease = { id: reviewPiece.id, digest: reviewPiece.digest, decision: 'release',
    operator: 'auditor', reason: '仍按旧允许列表核对放行' };
  assert.throws(() => f.gateway.review('factory', 'design', staleRelease), error =>
    error.code === 'review_policy_stale' && error.status === 409
    && error.details.policy.rule.version === 2
    && error.details.policy.reasons.includes('unapproved_media')
    && error.details.policy.explanation.some(line => line.includes('v2')));

  // 再次重启后查待办：每件材料都能看到当前适用版本与原因。
  f.reopen();
  const holdings = f.gateway.holdings('factory', 'design', { limit: 100 });
  const byId = new Map(holdings.items.map(item => [item.id, item]));
  assert.equal(byId.get(reviewPiece.id).policy.rule.version, 2);
  assert.deepEqual(byId.get(reviewPiece.id).policy.reasons, ['unapproved_media', 'local_review']);
  assert.equal(byId.get(promised.id).policy.commitment?.promiseId, 'promise-pdf-1');
  assert.deepEqual(byId.get(promised.id).policy.reasons, []);
  assert.deepEqual(byId.get(waiting.id).policy.reasons, ['unapproved_media']);
  assert.deepEqual(byId.get(tail.id).policy.reasons, []);

  // 旧待办改判拒绝；排空时承诺件在有效期内按 v2+承诺放行，无承诺旧件进入安全隔离。
  const deniedReview = f.gateway.review('factory', 'design', {
    ...staleRelease, decision: 'deny', reason: '公告生效后 PDF 不再准入且无承诺'
  });
  assert.equal(deniedReview.watermark, 3);
  assert.equal(deniedReview.reviewed.statement.kind, 'denied');
  assert.equal(deniedReview.reviewed.statement.detail.policy.rule.version, 2);

  const promisedReceipt = f.gateway.receipt(pin, 'design', promised.id);
  assert.equal(promisedReceipt.receipt.statement.kind, 'released');
  assert.equal(promisedReceipt.receipt.statement.detail.policy.rule.ruleRef, 'factory/design#v2');
  assert.equal(promisedReceipt.receipt.statement.detail.policy.commitment.promiseId, 'promise-pdf-1');
  assert.equal(f.gateway.verifySignature(promisedReceipt.receipt), true);
  assert.ok(f.gateway.policy('factory', 'design').promises[0].usedAt);

  const waitingHeld = f.gateway.holdings('factory', 'design', { limit: 100 }).items
    .find(item => item.id === waiting.id);
  assert.equal(waitingHeld.state, 'held');
  assert.deepEqual(waitingHeld.holds, ['unapproved_media']);
  assert.equal(waitingHeld.ruleVersion, 2);
  assert.throws(() => f.gateway.review('factory', 'design', {
    id: waiting.id, digest: waiting.digest, decision: 'release', operator: 'auditor', reason: '强行放行'
  }), code('hard_hold', 409));

  const deniedWaiting = f.gateway.review('factory', 'design', {
    id: waiting.id, digest: waiting.digest, decision: 'deny', operator: 'auditor', reason: '无承诺的旧暂存件按新规则拒绝'
  });
  assert.equal(deniedWaiting.watermark, 5);

  // 导出按放行顺序给出每件的规则版本与回执解释；v1 旧件按原记录仍可核验。
  const exported = f.gateway.export('factory', 'design', { limit: 20 });
  assert.deepEqual(exported.items.map(item => item.id), [legacy.id, promised.id, tail.id]);
  assert.deepEqual(exported.items.map(item => item.ruleVersion), [1, 2, 2]);
  assert.equal(exported.items[0].receipt.statement.detail.policy.rule.ruleRef, 'factory/design#v1');
  assert.equal(Buffer.from(exported.items[0].content, 'base64').toString(), pdfBody('已放行旧件').toString());
  assert.equal(exported.items[1].receipt.statement.detail.policy.commitment.promiseId, 'promise-pdf-1');
  for (const item of exported.items) {
    assert.equal(f.gateway.verifySignature(item.receipt), true);
  }
  assert.deepEqual(f.gateway.audit().issues, []);
  assert.deepEqual(f.gateway.auditStream('factory', 'design').issues, []);
  assert.equal(f.gateway.auditStream('factory', 'design').stream.sequence, 5);

  // 未涉及的传输流保持 v1 水位与规则，无需重建库。
  const identityAudit = f.gateway.auditStream('factory', 'identity');
  assert.deepEqual(identityAudit.issues, []);
  assert.equal(identityAudit.stream.sequence, 1);
  assert.deepEqual(f.gateway.policy('factory', 'identity').current.mediaTypes, ['text/plain']);
  const overview = f.gateway.policy();
  assert.deepEqual(overview.routes.map(route => route.key).sort(),
    ['factory/design', 'factory/identity', 'mediation/design']);
  assert.equal(overview.routes.find(route => route.key === 'factory/design').current.version, 2);

  // 单件轨迹同时保留当时版本与当前版本解释。
  const trace = f.gateway.explain('factory', 'design', legacy.id);
  assert.equal(trace.item.ruleVersion, 1);
  assert.equal(trace.item.recordedPolicy.rule.version, 1);
  assert.equal(trace.latestReceipt.statement.kind, 'released');
  assert.equal(trace.currentPolicy.rule.version, 2);

  // 再次重启后导出与查证结果不变。
  f.reopen();
  const reexported = f.gateway.export('factory', 'design', { limit: 20 });
  assert.deepEqual(reexported.items.map(item => item.id), [legacy.id, promised.id, tail.id]);
  assert.equal(f.gateway.verifySignature(reexported.items[0].receipt), true);
  assert.deepEqual(f.gateway.audit().issues, []);
});

test('承诺超出有效期不豁免新规则；策略登记校验严格且作用域仅限指定路由', t => {
  const f = fixture(t);
  const pin = f.pins.factory.pin;
  const pdf = pdfBody('过期承诺件');
  const raw = enc(f.factory, { mediaType: 'application/pdf' }, pdf);
  const digest = sha(canonical(raw.claims));

  const ruleOut = f.gateway.registerRule('factory', 'design', {
    mediaTypes: ['text/plain'], operator: 'officer', reason: '立即收紧'
  });
  assert.equal(ruleOut.current.version, 2);
  const promiseOut = f.gateway.promise('factory', 'design', {
    id: 'promise-expired', itemId: raw.claims.id, digest, mediaType: 'application/pdf',
    validFrom: now, validUntil: '2026-12-03T01:00:30.000Z', operator: 'officer', reason: '短窗口'
  });
  const noticeOut = f.gateway.announce('factory', 'design', {
    id: 'notice-scope', withdrawMedia: ['image/png'], effectiveAt: '2026-12-04T00:00:00.000Z',
    operator: 'officer', reason: '另一媒介公告'
  });
  assert.equal(f.gateway.verifySignature(ruleOut.proof), true);
  assert.equal(f.gateway.verifySignature(promiseOut.proof), true);
  assert.equal(f.gateway.verifySignature(noticeOut.proof), true);

  f.at('2026-12-03T01:00:31.000Z');
  const out = f.gateway.receive(pin, raw);
  assert.equal(out.receipt.statement.kind, 'held');
  assert.deepEqual(out.receipt.statement.detail.reasons, ['unapproved_media']);
  assert.equal(out.receipt.statement.detail.policy.commitment, null);
  assert.equal(out.receipt.statement.detail.policy.rule.version, 2);

  assert.throws(() => f.gateway.registerRule('factory', 'design', { mediaTypes: ['image/gif'] }),
    code('unknown_media', 400));
  assert.throws(() => f.gateway.announce('factory', 'design', {
    id: 'notice-scope', withdrawMedia: ['image/png'], effectiveAt: '2026-12-04T00:00:00.000Z',
    operator: 'officer', reason: '重复编号'
  }), code('notice_exists', 409));
  assert.throws(() => f.gateway.promise('factory', 'design', {
    id: 'promise-other', itemId: raw.claims.id, digest, mediaType: 'application/pdf',
    validUntil: '2026-12-03T02:00:00.000Z', operator: 'officer', reason: '同摘要重复承诺'
  }), code('promise_exists', 409));
  assert.throws(() => f.gateway.registerRule('factory', 'design', {
    mediaTypes: ['text/plain'], noticeId: 'missing-notice', operator: 'officer', reason: '悬空关联'
  }), code('notice_unknown', 404));

  // 同一次变更不波及其他路由：identity 与 mediation/design 仍在 v1。
  assert.equal(f.gateway.policy('factory', 'identity').current.version, 1);
  assert.equal(f.gateway.policy('mediation', 'design').current.version, 1);
  const scoped = f.gateway.registerRule('factory', 'identity', {
    mediaTypes: ['text/plain', 'image/png'], operator: 'officer', reason: '仅 identity 增加 PNG'
  });
  assert.equal(scoped.rule.version, 2);
  assert.deepEqual(f.gateway.policy('factory', 'identity').current.mediaTypes, ['image/png', 'text/plain']);
  assert.equal(f.gateway.policy('factory', 'design').current.mediaTypes.length, 1);
});

test('新规则生效后的同格式新来件按当前版本直接拦截，承诺只绑定摘要不泛化', t => {
  const f = fixture(t);
  const pin = f.pins.factory.pin;
  f.gateway.registerRule('factory', 'design', {
    mediaTypes: ['text/plain'], operator: 'officer', reason: 'PDF 停止'
  });
  // 一份没有任何承诺的全新 PDF 来件，在 v2 生效后到达。
  const freshPdf = enc(f.factory, { mediaType: 'application/pdf', id: 'fresh-pdf', seq: 1 }, pdfBody('新来件'));
  const out = f.gateway.receive(pin, freshPdf);
  assert.equal(out.receipt.statement.kind, 'held');
  assert.deepEqual(out.receipt.statement.detail.reasons, ['unapproved_media']);
  assert.equal(out.receipt.statement.detail.policy.rule.version, 2);
  assert.equal(out.receipt.statement.detail.policy.commitment, null);

  // 为另一份签发摘要登记的承诺不能豁免这份来件。
  const otherDigest = sha(canonical({ ...freshPdf.claims, id: 'other-pdf' }));
  f.gateway.promise('factory', 'design', {
    id: 'promise-other-digest', itemId: 'other-pdf', digest: otherDigest,
    mediaType: 'application/pdf', validUntil: '2026-12-04T00:00:00.000Z', operator: 'officer', reason: '别的件'
  });
  const again = f.gateway.receive(pin, freshPdf);
  assert.equal(again.replayed, true);
  const trace = f.gateway.explain('factory', 'design', 'fresh-pdf');
  assert.equal(trace.currentPolicy.commitment, null);
  assert.deepEqual(trace.currentPolicy.reasons, ['unapproved_media']);

  // 经办人按当前规则拒绝该 PDF，水位推进后，同路由的纯文本新来件照常放行。
  const freshDigest = sha(canonical(freshPdf.claims));
  const denied = f.gateway.review('factory', 'design', {
    id: 'fresh-pdf', digest: freshDigest, decision: 'deny', operator: 'auditor', reason: 'v2 已停止 PDF'
  });
  assert.equal(denied.watermark, 1);
  const text = enc(f.factory, { id: 'fresh-text', seq: 2, prior: freshDigest }, Buffer.from('新规则下的纯文本'));
  const textOut = f.gateway.receive(pin, text);
  assert.equal(textOut.receipt.statement.kind, 'released');
  assert.equal(textOut.receipt.statement.detail.policy.rule.version, 2);
  assert.deepEqual(f.gateway.auditStream('factory', 'design').issues, []);
});

const BASELINE_V1_SCHEMA = `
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
  PRIMARY KEY (route, seq),
  UNIQUE (route, id),
  UNIQUE (release_order)
) STRICT;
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
`;

test('v1 传输库升级到规则版本表后保留水位与既有处置，基线规则按信任目录播种', t => {
  const f = fixture(t);
  const trust = buildTrust(f.settings.trust);
  const legacyDb = join(f.dir, 'legacy-v1.sqlite');
  const digest = 'd'.repeat(64);
  const raw = new DatabaseSync(legacyDb);
  try {
    raw.exec(BASELINE_V1_SCHEMA);
    raw.prepare('INSERT INTO bindings(id,fingerprint) VALUES(1,?)').run(trust.fingerprint);
    raw.exec('PRAGMA user_version=1');
    raw.prepare('INSERT INTO streams(route,durable_seq,durable_digest) VALUES(?,?,?)')
      .run('factory/design', 1, digest);
    raw.prepare(`INSERT INTO packets
      (route,id,seq,digest,prior,state,claim_json,signature,pin,first_seen,body,holds_json,release_order)
      VALUES (?,?,1,?,'${'0'.repeat(64)}','released',?,?,?,?,?,'[]',1)`)
      .run('factory/design', 'legacy-kept', digest,
        JSON.stringify({ id: 'legacy-kept', mediaType: 'text/plain' }), 's'.repeat(86),
        fakePins.factory.pin, now, Buffer.from('升级前已放行的正文'));
  } finally {
    raw.close();
  }

  const upgraded = openGateway({
    trust: f.settings.trust,
    database: legacyDb,
    signingMaterial: () => f.seal.privatePem
  }, () => now);
  try {
    const auditStream = upgraded.auditStream('factory', 'design');
    assert.deepEqual(auditStream.issues, []);
    assert.equal(auditStream.stream.sequence, 1);
    assert.equal(auditStream.stream.digest, digest);
    const view = upgraded.policy('factory', 'design');
    assert.deepEqual(view.versions.map(v => [v.version, v.origin]), [[1, 'baseline']]);
    assert.deepEqual(view.current.mediaTypes, ['application/pdf', 'text/plain']);
    assert.deepEqual(upgraded.audit().issues, []);
    // 升级后新规则仍可登记并作用于同一库，水位继续推进。
    const next = upgraded.registerRule('factory', 'design', {
      mediaTypes: ['text/plain'], operator: 'officer', reason: '升级后首次登记'
    });
    assert.equal(next.rule.version, 2);
    assert.equal(upgraded.policy('factory', 'design').current.version, 2);
  } finally {
    upgraded.close();
  }
});
