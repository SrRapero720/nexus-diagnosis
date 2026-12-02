import { writeFile, mkdir } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import assert from 'node:assert/strict';

const modules = resolve('build/mcp-client/node_modules/@modelcontextprotocol/sdk/dist/esm');
const { Client } = await import(pathToFileURL(resolve(modules, 'client/index.js')));
const { StreamableHTTPClientTransport } = await import(pathToFileURL(resolve(modules, 'client/streamableHttp.js')));
const client = new Client({ name: 'nexus-live-verification', version: '2.0.0' });
const evidence = { at: new Date().toISOString(), checks: [] };
const CORE = ['nexus_connect', 'nexus_disconnect', 'nexus_overview', 'nexus_checks', 'nexus_warnings', 'nexus_result', 'nexus_test_run',
  'nexus_adapters', 'nexus_devices', 'nexus_ping', 'nexus_traceroute', 'nexus_settings', 'nexus_settings_set', 'nexus_job', 'nexus_window'];
const IDENTITY = { harness: 'nexus-live-verification', model: `node ${process.version}`, workspace: process.cwd(), access: 'control' };
async function call(name, arguments_ = {}) {
  const result = await client.callTool({ name, arguments: arguments_ });
  assert.ok(!result.isError, `${name}: ${result.content?.[0]?.text}`);
  assert.ok(result.structuredContent, `${name} returned no structuredContent`);
  evidence.checks.push({ name, arguments: arguments_, success: true });
  console.log(`${name}: ${result.content[0].text}`);
  return result.structuredContent;
}
// EL USUARIO ACEPTA EN NEXUS. MIENTRAS NO RESPONDA EL SERVIDOR CONTESTA "pending" Y SE VUELVE A LLAMAR
async function authorize() {
  console.log('Accept the access request in NeXus and keep "Permitir cambios del sistema" checked.');
  for (let attempt = 0; attempt < 20; attempt++) {
    const result = await client.callTool({ name: 'nexus_connect', arguments: IDENTITY });
    if (!result.isError) return result.structuredContent;
    const text = result.content?.[0]?.text ?? '';
    if (!text.includes('pending')) throw new Error(text);
  }
  throw new Error('The user did not answer the NeXus dialog');
}
try {
  await client.connect(new StreamableHTTPClientTransport(new URL('http://127.0.0.1:1032/mcp')));
  const list = await client.listTools();
  const names = list.tools.map(tool => tool.name);
  for (const name of CORE) assert.ok(names.includes(name), `missing ${name}`);
  for (const tool of list.tools) for (const hint of ['readOnlyHint', 'destructiveHint', 'idempotentHint', 'openWorldHint'])
    assert.equal(typeof tool.annotations?.[hint], 'boolean', `${tool.name} ${hint}`);
  evidence.tools = names;
  console.log(`initialize + tools/list: ${names.length} tools`);
  const refused = await client.callTool({ name: 'nexus_overview', arguments: {} });
  assert.equal(refused.isError, true);
  assert.match(refused.content[0].text, /nexus_connect/);
  const grant = await authorize();
  assert.match(grant.token, /^[0-9a-f]{64}$/);
  evidence.grant = { ...grant, token: undefined };
  const overview = await call('nexus_overview');
  evidence.overview = overview;
  const adapters = await call('nexus_adapters', { upOnly: true });
  assert.ok(adapters.items.length > 0);
  await call('nexus_checks', { state: 'problems' });
  await call('nexus_warnings');
  await call('nexus_computer');
  const ping = await call('nexus_ping', { host: '127.0.0.1', count: 3, intervalMs: 200, timeoutMs: 500, waitS: 10 });
  assert.equal(ping.state, 'completed');
  assert.equal(ping.result.received, 3);
  evidence.ping = ping.result;
  const trace = await call('nexus_traceroute', { host: '127.0.0.1', maxHops: 2, waitS: 20 });
  assert.equal(trace.state, 'completed');
  assert.ok(trace.result.legs.at(-1).hops.length >= 1);
  for (const test of ['dns', 'pmtu', 'nat', 'link']) {
    const job = await call('nexus_test_run', { test, waitS: 25 });
    const done = job.state === 'running' ? await call('nexus_job', { id: job.id, waitS: 25 }) : job;
    evidence.checks.push({ test, state: done.state });
  }
  const cached = await call('nexus_result', { test: 'ping' });
  assert.ok(cached.result || cached.job);
  const long = await call('nexus_ping', { host: '127.0.0.1', count: 100, intervalMs: 1000 });
  await call('nexus_job_cancel', { id: long.id });
  assert.equal((await call('nexus_job', { id: long.id, waitS: 5 })).state, 'cancelled');
  const invalid = await client.callTool({ name: 'nexus_settings_set', arguments: { values: { 'ping.count': -1 } } });
  assert.equal(invalid.isError, true);
  const current = (await call('nexus_settings', { keys: ['ping.count'] })).settings[0].value;
  const next = current === 4 ? 5 : 4;
  const preview = await call('nexus_settings_set', { values: { 'ping.count': next } });
  assert.ok(preview.preview && preview.confirmWith);
  try {
    const applied = await call('nexus_settings_set', { values: { 'ping.count': next }, confirm: true, waitS: 10 });
    assert.equal(applied.state, 'completed');
  } finally {
    await call('nexus_settings_set', { values: { 'ping.count': current } });
    await call('nexus_settings_set', { values: { 'ping.count': current }, confirm: true, waitS: 10 });
  }
  const background = await client.callTool({ name: 'nexus_settings_set', arguments: { values: { 'background.mcp': true } } });
  assert.equal(background.isError, true);
  const primary = adapters.items.find(item => item.primary) ?? adapters.items[0];
  const driver = await call('nexus_driver_props', { adapter: primary.id, limit: 5 });
  evidence.driverProperties = driver.total;
  await call('nexus_window');
  await call('nexus_window', { action: 'minimize' });
  await call('nexus_window', { action: 'show' });
  // EL TOKEN ABRE OTRA SESION SIN DIALOGO
  const again = new Client({ name: 'nexus-live-verification', version: '2.0.0' });
  await again.connect(new StreamableHTTPClientTransport(new URL('http://127.0.0.1:1032/mcp'), {
    requestInit: { headers: { Authorization: `Bearer ${grant.token}` } },
  }));
  try {
    const reused = await again.callTool({ name: 'nexus_overview', arguments: {} });
    assert.equal(reused.isError, false, reused.content?.[0]?.text);
  } finally { await again.close(); }
  evidence.success = true;
} finally {
  await client.close();
  await mkdir('build/reports/mcp', { recursive: true });
  await writeFile('build/reports/mcp/live.json', JSON.stringify(evidence, null, 2));
}
