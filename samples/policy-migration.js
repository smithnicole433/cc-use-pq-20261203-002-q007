// 路由准入规则版本化迁移的端到端合成验证。
// 场景：factory/design 基线 v1 允许 text/plain 与 application/pdf；
// 接收站先公告 PDF 将于约定时刻停止，再为个别已登记签发件登记限时承诺，
// 随后登记并生效仅允许 text/plain 的 v2；验证：
//   1) 公告/承诺/规则凭据可由接收印鉴验证；
//   2) 生效前后不同的接收承诺：有承诺的 PDF 在有效期内放行，无承诺的旧暂存件改走安全拒绝；
//   3) 网关进程重启后再次查待办、提交复核，结论由库内规则版本决定；
//   4) 重启后按原记录导出并查证 v1 时期已放行的件；
//   5) 未涉及的 factory/identity 流水位与规则不变。
import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import { execFile, spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer as createNetServer } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { localAuthority, registry, sampleKeys } from './local-authority.js';
import { verifyReceipt } from '../ledger/receipt.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const exec = promisify(execFile);
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

function pickFreePort() {
  return new Promise((resolve, reject) => {
    const probe = createNetServer();
    probe.listen(0, '127.0.0.1', () => {
      const port = probe.address().port;
      probe.close(() => resolve(port));
    });
    probe.on('error', reject);
  });
}

async function cli(tool, ...args) {
  const result = await exec(process.execPath, [join(root, 'bin', `${tool}.js`), ...args], {
    cwd: root, timeout: 30_000, maxBuffer: 2 * 1024 * 1024,
    env: { ...process.env, NODE_NO_WARNINGS: '1' }
  });
  return JSON.parse(result.stdout);
}

async function cliFails(tool, ...args) {
  try {
    await cli(tool, ...args);
  } catch (error) {
    const raw = error.stderr || error.stdout || '{}';
    const line = raw.split('\n').find(item => item.trimStart().startsWith('{"error"'));
    const parsed = JSON.parse(line ?? raw);
    return { code: parsed.error?.code, message: parsed.error?.message, details: parsed.error?.details };
  }
  throw new Error(`期望 ${tool} ${args.slice(1).join(' ')} 失败，但成功了`);
}

async function writeJson(dir, name, value) {
  const path = join(dir, name);
  await writeFile(path, JSON.stringify(value, null, 2), { mode: 0o600 });
  return path;
}

function pdfBytes(label) {
  return Buffer.from(`%PDF-1.4\n% 合成局部媒体材料：${label}\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n`);
}

const dir = await mkdtemp(join(tmpdir(), 'policy-migration-'));
const report = { steps: [] };
function record(name, value) {
  const entry = { step: name };
  if (Array.isArray(value)) {
    entry.items = value;
  } else if (value && typeof value === 'object') {
    Object.assign(entry, value);
  } else {
    entry.value = value;
  }
  report.steps.push(entry);
  console.log(`✓ ${name}`);
}

let receiver;
let stopped;
async function startReceiver(configPath) {
  receiver = spawn(process.execPath, [join(root, 'bin', 'gateway.js'), 'serve', configPath], {
    cwd: root, stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, NODE_NO_WARNINGS: '1' }
  });
  stopped = once(receiver, 'exit');
  let ready = '';
  let diagnostic = '';
  receiver.stdout.on('data', chunk => { ready += chunk; });
  receiver.stderr.on('data', chunk => { diagnostic += chunk; });
  const deadline = Date.now() + 10_000;
  while (!ready.trim().endsWith('}') && receiver.exitCode === null && Date.now() < deadline) {
    await sleep(30);
  }
  assert.ok(ready.includes('HTTPS/mTLS'), diagnostic);
  return JSON.parse(ready);
}
async function stopReceiver() {
  if (receiver && receiver.exitCode === null) {
    receiver.kill('SIGTERM');
    await Promise.race([stopped, sleep(5000).then(() => {})]);
    if (receiver.exitCode === null) {
      receiver.kill('SIGKILL');
    }
  }
}

try {
  const pki = localAuthority(dir);
  const senderKeys = sampleKeys();
  const otherKeys = sampleKeys();
  const receiptKeys = sampleKeys();
  const receiptKey = join(dir, 'receipt-key.pem');
  const senderKey = join(dir, 'signing-key.pem');
  await writeFile(receiptKey, receiptKeys.privatePem, { mode: 0o600 });
  await writeFile(join(dir, 'receipt-public.pem'), receiptKeys.publicPem, { mode: 0o600 });
  await writeFile(senderKey, senderKeys.privatePem, { mode: 0o600 });

  const effectiveAt = new Date(Date.now() + 30_000).toISOString();
  const promiseUntil = new Date(Date.now() + 240_000).toISOString();
  report.effectiveAt = effectiveAt;
  const port = await pickFreePort();

  const receiveConfig = await writeJson(dir, 'receive.json', {
    trust: registry(pki, senderKeys, otherKeys, receiptKeys),
    database: 'receiver.sqlite',
    sealKey: receiptKey,
    tls: pki.server.paths,
    port
  });
  const endpoint = await startReceiver(receiveConfig);
  assert.equal(endpoint.port, port);
  record('gateway-serve', endpoint);

  const sendConfig = await writeJson(dir, 'send.json', {
    identity: { source: 'factory', destination: 'receiving', keyId: 'signing', streams: ['design', 'identity'] },
    database: 'factory.sqlite',
    signKey: senderKey,
    receiverSeal: { id: 'receipt-seal', publicKey: join(dir, 'receipt-public.pem') },
    tls: pki.factory.paths,
    serverPin: pki.server.pin,
    port
  });

  // 合成局部媒体材料：4 份 PDF（不同处置/承诺状态）与 2 份纯文本。
  const files = {
    legacyPdf: join(dir, 'body-legacy.pdf'),
    reviewPdf: join(dir, 'body-review.pdf'),
    promisedPdf: join(dir, 'body-promised.pdf'),
    waitingPdf: join(dir, 'body-wait.pdf'),
    tailTxt: join(dir, 'body-tail.txt'),
    identityTxt: join(dir, 'body-identity.txt')
  };
  await writeFile(files.legacyPdf, pdfBytes('v1 时期已正式放行的旧件'), { mode: 0o600 });
  await writeFile(files.reviewPdf, pdfBytes('旧待办复核件'), { mode: 0o600 });
  await writeFile(files.promisedPdf, pdfBytes('有明确限时承诺的签发件'), { mode: 0o600 });
  await writeFile(files.waitingPdf, pdfBytes('只有暂存回执的缺口等待件'), { mode: 0o600 });
  await writeFile(files.tailTxt, Buffer.from('合成纯文本尾件：新规则下仍允许'), { mode: 0o600 });
  await writeFile(files.identityTxt, Buffer.from('未涉及传输流 identity 的合成说明'), { mode: 0o600 });

  const stage = async (stream, id, media, handling, file) =>
    cli('sender', 'stage', sendConfig, stream, id, media, handling, file);
  const legacy = await stage('design', 'pdf-legacy', 'application/pdf', 'routine', files.legacyPdf);
  const reviewPiece = await stage('design', 'pdf-review', 'application/pdf', 'review-required', files.reviewPdf);
  const promised = await stage('design', 'pdf-promised', 'application/pdf', 'routine', files.promisedPdf);
  const waiting = await stage('design', 'pdf-wait', 'application/pdf', 'routine', files.waitingPdf);
  const tail = await stage('design', 'txt-tail', 'text/plain', 'routine', files.tailTxt);
  const identityPiece = await stage('identity', 'id-note', 'text/plain', 'routine', files.identityTxt);
  assert.equal(legacy.sequence, 1);
  assert.equal(reviewPiece.sequence, 2);
  assert.equal(promised.sequence, 3);
  assert.equal(waiting.sequence, 4);
  assert.equal(tail.sequence, 5);

  const send = async (stream, id) => cli('sender', 'send', sendConfig, stream, id);
  const legacySend = await send('design', legacy.id);
  assert.equal(legacySend.state, 'released');
  const reviewSend = await send('design', reviewPiece.id);
  assert.equal(reviewSend.state, 'held');
  const waitingSend = await send('design', waiting.id);
  assert.equal(waitingSend.state, 'buffered');
  const promisedSend = await send('design', promised.id);
  assert.equal(promisedSend.state, 'buffered');
  const tailSend = await send('design', tail.id);
  assert.equal(tailSend.state, 'buffered');
  const identitySend = await send('identity', identityPiece.id);
  assert.equal(identitySend.state, 'released');
  record('pre-change-delivery', {
    legacy: legacySend.state, review: reviewSend.state, waiting: waitingSend.state,
    promised: promisedSend.state, tail: tailSend.state, identity: identitySend.state
  });

  // 1) 登记公告：公告生效日起 factory/design 停止 application/pdf。
  const noticeFile = await writeJson(dir, 'notice.json', {
    id: 'notice-pdf-stop',
    withdrawMedia: ['application/pdf'],
    effectiveAt,
    operator: 'policy-officer',
    reason: '窗口公告：自约定时刻起 factory/design 停止接收 PDF 媒介'
  });
  const noticeResult = await cli('gateway', 'announce', receiveConfig, 'factory', 'design', noticeFile);
  const sealKey = createPublicKey(receiptKeys.publicPem);
  const sealTrust = { id: 'receipt-seal', key: sealKey };
  assert.equal(verifyReceipt(noticeResult.proof, sealTrust), true);
  record('announce-registered', { noticeId: noticeResult.notice.noticeId, effectiveAt: noticeResult.notice.effectiveAt, proofVerified: true });

  // 2) 为个别已登记签发件（摘要来自发送簿 stage 回执）登记明确的限时接收承诺。
  const promiseFile = await writeJson(dir, 'promise.json', {
    id: 'promise-pdf-committed',
    itemId: promised.id,
    digest: promised.digest,
    mediaType: 'application/pdf',
    validUntil: promiseUntil,
    operator: 'policy-officer',
    reason: '公告生效前对已登记签发件 pdf-promised 的限时接收承诺'
  });
  const promiseResult = await cli('gateway', 'promise', receiveConfig, 'factory', 'design', promiseFile);
  assert.equal(verifyReceipt(promiseResult.proof, sealTrust), true);
  record('commitment-registered', {
    promiseId: promiseResult.promise.promiseId, itemId: promised.id,
    digest: promised.digest, validUntil: promiseResult.promise.validUntil, proofVerified: true
  });

  // 3) 登记并生效 v2 路由准入规则（完整允许列表仅 text/plain），与公告关联、同一时刻生效。
  const ruleFile = await writeJson(dir, 'rule-v2.json', {
    mediaTypes: ['text/plain'],
    effectiveAt,
    noticeId: 'notice-pdf-stop',
    operator: 'policy-officer',
    reason: '迁移生效版：factory/design 准入列表移除 application/pdf'
  });
  const ruleResult = await cli('gateway', 'activate', receiveConfig, 'factory', 'design', ruleFile);
  assert.equal(verifyReceipt(ruleResult.proof, sealTrust), true);
  assert.equal(ruleResult.rule.version, 2);
  assert.deepEqual(ruleResult.rule.mediaTypes, ['text/plain']);
  assert.equal(ruleResult.current.version, 1, '生效时刻未到前当前规则仍为 v1');
  record('rule-v2-registered-scheduled', { ruleRef: ruleResult.rule.ruleRef, effectiveAt: ruleResult.rule.effectiveAt, proofVerified: true });

  // 4) 重启网关进程：策略、公告、承诺全部从接收库重新加载（端口固定，发送配置不变）。
  await stopReceiver();
  const endpoint2 = await startReceiver(receiveConfig);
  assert.equal(endpoint2.port, port);
  record('gateway-restarted', { port: endpoint2.port });

  // 等待公告/规则约定时刻到达，当前适用版本切换为 v2。
  let view;
  const deadline = Date.now() + 60_000;
  do {
    view = await cli('gateway', 'policy', receiveConfig, 'factory', 'design');
    if (view.current.version === 2) break;
    await sleep(500);
  } while (Date.now() < deadline);
  assert.equal(view.current.version, 2, 'v2 应在公告生效时刻成为当前规则');
  record('rule-v2-active', { current: view.current.ruleRef, effectiveAt: view.current.effectiveAt });

  // 5) 查待办：旧待办 pdf-review 仍显示旧 holds，但实时策略解释已是 v2 下的双原因。
  const holdingsBefore = await cli('gateway', 'holdings', receiveConfig, 'factory', 'design', '0', '50');
  const todoById = new Map(holdingsBefore.items.map(item => [item.id, item]));
  const reviewTodo = todoById.get(reviewPiece.id);
  assert.ok(reviewTodo, '旧待办应仍在 holdings 中');
  assert.equal(reviewTodo.policy.rule.version, 2);
  assert.deepEqual(reviewTodo.policy.reasons, ['unapproved_media', 'local_review']);
  record('holdings-explain-v2', {
    reviewTodoHolds: reviewTodo.holds,
    liveReasons: reviewTodo.policy.reasons,
    explanation: reviewTodo.policy.explanation
  });

  // 6) 审核员按旧规则提交 release：系统拒绝并告知决定在 v2 下是否仍有效。
  const staleReviewFile = await writeJson(dir, 'review-release-stale.json', {
    id: reviewPiece.id, digest: reviewPiece.digest, decision: 'release',
    operator: 'local-auditor', reason: '迁移前按 PDF 允许列表准备的放行'
  });
  const stale = await cliFails('gateway', 'review', receiveConfig, 'factory', 'design', staleReviewFile);
  assert.equal(stale.code, 'review_policy_stale');
  assert.equal(stale.details.policy.rule.version, 2);
  assert.ok(stale.details.policy.reasons.includes('unapproved_media'));
  record('auditor-stale-decision-rejected', stale);

  // 7) 审核员改判拒绝原待办；同一事务排空链：
  //    pdf-promised 凭有效承诺在 v2 下放行；pdf-wait 无承诺被重新评估为安全隔离。
  const denyReviewFile = await writeJson(dir, 'review-deny-review.json', {
    id: reviewPiece.id, digest: reviewPiece.digest, decision: 'deny',
    operator: 'local-auditor', reason: '公告已生效且该件无限时承诺，改走安全拒绝'
  });
  const denyReview = await cli('gateway', 'review', receiveConfig, 'factory', 'design', denyReviewFile);
  assert.equal(denyReview.reviewed.statement.kind, 'denied');
  assert.equal(denyReview.watermark, 3);
  record('reviewed-old-todo-denied', { watermark: denyReview.watermark, kind: denyReview.reviewed.statement.kind });

  const promisedTrace = await cli('gateway', 'explain', receiveConfig, 'factory', 'design', promised.id);
  assert.equal(promisedTrace.latestReceipt.statement.kind, 'released');
  assert.equal(promisedTrace.latestReceipt.statement.detail.policy.rule.ruleRef, 'factory/design#v2');
  assert.equal(promisedTrace.latestReceipt.statement.detail.policy.commitment.promiseId, 'promise-pdf-committed');
  assert.equal(verifyReceipt(promisedTrace.latestReceipt, sealTrust), true);
  record('committed-pdf-released-under-v2', {
    receiptIndex: promisedTrace.latestReceipt.index,
    ruleRef: promisedTrace.latestReceipt.statement.detail.policy.rule.ruleRef,
    commitment: promisedTrace.latestReceipt.statement.detail.policy.commitment.promiseId
  });

  const holdingsAfter = await cli('gateway', 'holdings', receiveConfig, 'factory', 'design', '0', '50');
  const waitingTodo = holdingsAfter.items.find(item => item.id === waiting.id);
  assert.equal(waitingTodo.state, 'held');
  assert.deepEqual(waitingTodo.holds, ['unapproved_media']);
  assert.equal(waitingTodo.policy.commitment, null);
  record('uncommitted-buffered-pdf-quarantined', {
    holds: waitingTodo.holds, ruleRef: waitingTodo.policy.rule.ruleRef,
    explanation: waitingTodo.policy.explanation
  });

  // 8) 处理原来件：对无承诺的旧暂存 PDF 执行安全拒绝，排空最后一份纯文本。
  const denyWaitingFile = await writeJson(dir, 'review-deny-waiting.json', {
    id: waiting.id, digest: waiting.digest, decision: 'deny',
    operator: 'local-auditor', reason: '只有暂存回执的旧件不能凭旧状态取得许可'
  });
  const denyWaiting = await cli('gateway', 'review', receiveConfig, 'factory', 'design', denyWaitingFile);
  assert.equal(denyWaiting.watermark, 5);
  assert.equal(denyWaiting.reviewed.statement.kind, 'denied');
  record('uncommitted-pdf-denied', { watermark: denyWaiting.watermark });

  // 发送簿经 mTLS 回执同步最终状态（发送端同样验印鉴与绑定）。
  for (const [stream, id] of [['design', legacy.id], ['design', reviewPiece.id], ['design', promised.id],
    ['design', waiting.id], ['design', tail.id], ['identity', identityPiece.id]]) {
    const observed = await cli('sender', 'receipt', sendConfig, stream, id);
    record(`sender-observed-${id}`, { state: observed.state, receiptIndex: observed.receipt?.index });
  }

  // 9) 导出：只有正式放行的三件，且各自带适用规则版本与可验回执。
  const exported = await cli('gateway', 'export', receiveConfig, 'factory', 'design', '0', '20');
  assert.deepEqual(exported.items.map(item => item.id), [legacy.id, promised.id, tail.id]);
  assert.deepEqual(exported.items.map(item => item.ruleVersion), [1, 2, 2]);
  const legacyItem = exported.items[0];
  assert.equal(legacyItem.receipt.statement.detail.policy.rule.ruleRef, 'factory/design#v1');
  assert.equal(Buffer.from(legacyItem.content, 'base64').toString(), await readFile(files.legacyPdf, 'utf8'));
  assert.ok(Buffer.from(exported.items[1].content, 'base64').equals(await readFile(files.promisedPdf)));
  assert.equal(Buffer.from(exported.items[2].content, 'base64').toString(),
    await readFile(files.tailTxt, 'utf8'));
  for (const item of exported.items) {
    assert.equal(verifyReceipt(item.receipt, sealTrust), true, `${item.id} 导出回执验签失败`);
  }
  record('export-explains-versions', exported.items.map(item => ({
    id: item.id, mediaType: item.mediaType, ruleVersion: item.ruleVersion,
    ruleRef: item.ruleRef, receiptIndex: item.receipt.index,
    commitment: item.receipt.statement.detail.policy.commitment?.promiseId ?? null
  })));

  const audit = await cli('gateway', 'audit', receiveConfig, '0', '100');
  assert.deepEqual(audit.issues, []);
  const auditStream = await cli('gateway', 'audit-stream', receiveConfig, 'factory', 'design', '0', '50');
  assert.deepEqual(auditStream.issues, []);
  assert.equal(auditStream.stream.sequence, 5);
  const identityAudit = await cli('gateway', 'audit-stream', receiveConfig, 'factory', 'identity', '0', '50');
  assert.deepEqual(identityAudit.issues, []);
  assert.equal(identityAudit.stream.sequence, 1);
  record('audit-clean', { receiptTail: audit.tail, designWatermark: auditStream.stream.sequence,
    identityWatermark: identityAudit.stream.sequence });

  const overview = await cli('gateway', 'policy', receiveConfig);
  const identityView = overview.routes.find(route => route.key === 'factory/identity');
  assert.equal(identityView.current.version, 1);
  assert.deepEqual(identityView.baselineMediaTypes, ['text/plain']);
  const designView = await cli('gateway', 'policy', receiveConfig, 'factory', 'design');
  assert.equal(designView.versions.length, 2);
  assert.equal(designView.promises[0].status, 'valid');
  assert.ok(designView.promises[0].usedAt);
  record('scope-unchanged-streams', {
    identityCurrent: identityView.current.ruleRef,
    designVersions: designView.versions.map(v => v.ruleRef),
    notices: designView.notices.map(n => ({ id: n.noticeId, effectiveAt: n.effectiveAt, withdraw: n.withdrawMedia }))
  });

  // 10) 再次重启网关，按原记录重新导出并查证 v1 已放行件（历史签收按当时规则可核验）。
  await stopReceiver();
  await startReceiver(receiveConfig);
  const reexported = await cli('gateway', 'export', receiveConfig, 'factory', 'design', '0', '20');
  assert.deepEqual(reexported.items.map(item => item.id), [legacy.id, promised.id, tail.id]);
  const legacyAgain = reexported.items[0];
  assert.equal(legacyAgain.ruleVersion, 1);
  assert.equal(legacyAgain.receipt.index, legacyItem.receipt.index);
  assert.equal(legacyAgain.receipt.digest, legacyItem.receipt.digest);
  assert.equal(verifyReceipt(legacyAgain.receipt, sealTrust), true);
  const auditAfterRestart = await cli('gateway', 'audit', receiveConfig, '0', '100');
  assert.deepEqual(auditAfterRestart.issues, []);
  record('restart-reverify-legacy-v1', {
    legacyId: legacy.id, receiptIndex: legacyAgain.receipt.index,
    ruleRef: legacyAgain.receipt.statement.detail.policy.rule.ruleRef,
    receiptVerified: true, auditIssues: auditAfterRestart.issues.length
  });

  console.log('\n=== 策略迁移合成验证报告 ===');
  console.log(JSON.stringify(report, null, 2));
  console.log('\n全部断言通过：公告→承诺→v2 生效→旧决定失效提示→重启复核→差异化处置→重启后原记录查证。');
} catch (error) {
  console.error('策略迁移验证失败：', error?.stack || error);
  process.exitCode = 1;
} finally {
  await stopReceiver();
  await rm(dir, { force: true, recursive: true });
}
