import { mkdir } from 'node:fs/promises';
import { readFileSync, statSync } from 'node:fs';
import { dirname } from 'node:path';
import { createTransport } from '../gateway/https.js';
import { demand, parseJson, safeNum } from '../wire/value.js';

const instructions = {
  usage: 'node bin/gateway.js 命令 [配置文件] [参数]',
  commands: [
    'serve 配置文件',
    'holdings 配置文件 来源站 传输流 [起始序号] [页大小]',
    'review 配置文件 来源站 传输流 处置文件',
    'export 配置文件 来源站 传输流 [起始回执号] [页大小]',
    'explain 配置文件 来源站 传输流 材料编号',
    'announce 配置文件 来源站 传输流 公告文件（别名 notice）',
    'activate 配置文件 来源站 传输流 规则文件（别名 rule）：登记并生效一版路由准入规则',
    'promise 配置文件 来源站 传输流 承诺文件（别名 commitment/commit）：个别签发件的限时接收承诺',
    'policy 配置文件 [来源站 传输流]（别名 rules）：查看规则版本、公告与承诺',
    'audit 配置文件 [起始回执号] [页大小]',
    'audit-stream 配置文件 来源站 传输流 [起始序号] [页大小]'
  ]
};

function output(data) {
  console.log(JSON.stringify(data, null, 2));
}

function filters(raw) {
  const options = {};
  demand(raw.length <= 2, 'arguments', '页参数数量不正确');
  if (raw[0] !== undefined) {
    options.after = parseNumber(raw[0], '起始位置', 0);
  }
  if (raw[1] !== undefined) {
    options.limit = parseNumber(raw[1], '页大小', 1);
  }
  return options;
}

function parseNumber(raw, field, min) {
  const value = /^\d+$/.test(raw) ? Number(raw) : NaN;
  return safeNum(value, field, min);
}

function jsonFile(file, max = 16_384, label = '处置 JSON 文件') {
  demand(file && statSync(file).isFile() && statSync(file).size <= max,
    'review_input', `需要可读的${label}`);
  return parseJson(readFileSync(file));
}

function reviewFile(file) {
  return jsonFile(file, 8192, '处置 JSON 文件');
}

function runAction(api, action, args) {
  if (action === 'audit') {
    return api.audit(filters(args));
  }
  if (action === 'policy' || action === 'rules') {
    if (args.length === 0) {
      return api.policy();
    }
    const [source, route] = args;
    demand(source && route && args.length <= 2, 'arguments', '需要指定来源站和传输流，或不带参数查看总览');
    return api.policy(source, route);
  }
  const [source, route, ...rest] = args;
  demand(source && route, 'arguments', '需要指定来源站和传输流');
  switch (action) {
    case 'holdings':
      return api.holdings(source, route, filters(rest));
    case 'export':
      return api.export(source, route, filters(rest));
    case 'audit-stream':
      return api.auditStream(source, route, filters(rest));
    case 'explain':
      demand(rest.length === 1, 'arguments', '需要指定一个材料编号');
      return api.explain(source, route, rest[0]);
    case 'review':
      demand(rest.length === 1, 'arguments', '需要指定一个处置文件');
      return api.review(source, route, reviewFile(rest[0]));
    case 'announce':
    case 'notice':
      demand(rest.length === 1, 'arguments', '需要指定一个公告文件');
      return api.announce(source, route, jsonFile(rest[0], 16_384, '公告 JSON 文件'));
    case 'activate':
    case 'rule':
      demand(rest.length === 1, 'arguments', '需要指定一个规则文件');
      return api.registerRule(source, route, jsonFile(rest[0], 16_384, '规则 JSON 文件'));
    case 'promise':
    case 'commitment':
    case 'commit':
      demand(rest.length === 1, 'arguments', '需要指定一个承诺文件');
      return api.promise(source, route, jsonFile(rest[0], 16_384, '承诺 JSON 文件'));
    default:
      demand(false, 'arguments', '未知命令');
  }
}

function serve(api, settings, args) {
  demand(args.length === 0, 'arguments', '启动只接受配置文件');
  api.assertReady();
  const server = createTransport(api, settings.tls(), error =>
    console.error(JSON.stringify({ code: error.code ?? 'transport_error' })));
  let closed = false;
  function close() {
    if (!closed) {
      closed = true;
      api.close();
    }
  }
  server.once('error', error => {
    console.error(error.message);
    close();
    process.exitCode = 1;
  });
  server.listen(settings.port, '127.0.0.1', () =>
    output({ address: '127.0.0.1', port: server.address().port, protocol: 'HTTPS/mTLS' }));
  for (const signal of ['SIGINT', 'SIGTERM']) {
    process.once(signal, () => server.close(close));
  }
}

async function main() {
  const [action, configFile, ...args] = process.argv.slice(2);
  if (action === undefined || action === '--help') {
    output(instructions);
    return;
  }
  demand(configFile, 'arguments', '需要指定本地配置文件');
  const { loadConfig, openGateway } = await import('../gateway/application.js');
  const settings = loadConfig(configFile);
  await mkdir(dirname(settings.database), { recursive: true, mode: 0o700 });
  const api = openGateway(settings);
  if (action === 'serve') {
    try {
      serve(api, settings, args);
    } catch (error) {
      api.close();
      throw error;
    }
    return;
  }
  try {
    const result = runAction(api, action, args);
    output(result);
    if (result.issues?.length) {
      process.exitCode = 2;
    }
  } finally {
    api.close();
  }
}

main().catch(error => {
  const payload = { code: error.code ?? 'invalid_operation', message: error.message };
  if (error.details !== undefined) {
    payload.details = error.details;
  }
  console.error(JSON.stringify({ error: payload }));
  process.exitCode = 1;
});
