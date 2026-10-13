import { writeFile, mkdir } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import assert from 'node:assert/strict';

const modules = resolve('build/mcp-client/node_modules/@modelcontextprotocol/sdk/dist/esm');
const { Client } = await import(pathToFileURL(resolve(modules, 'client/index.js')));
const { StreamableHTTPClientTransport } = await import(pathToFileURL(resolve(modules, 'client/streamableHttp.js')));
const client = new Client({ name: 'nexus-live-verification', version: '1.0.0' });
const evidence = { at: new Date().toISOString(), checks: [] };
const TOOLS = ['nexus_adapter', 'nexus_configure', 'nexus_connect', 'nexus_device', 'nexus_evaluate', 'nexus_job', 'nexus_load', 'nexus_mode',
  'nexus_network', 'nexus_ping', 'nexus_results', 'nexus_settings', 'nexus_status', 'nexus_traceroute', 'nexus_window'];
const IDENTITY = { harness: 'nexus-live-verification', model: `node ${process.version}`, workspace: process.cwd() };
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
async function call(name, arguments_ = {}) {
  const result = await client.callTool({ name, arguments: arguments_ });
  assert.ok(!result.isError, `${name}: ${result.content?.[0]?.text}`);
  const data = result.structuredContent?.data ?? JSON.parse(result.content[0].text).data;
  evidence.checks.push({ name, arguments: arguments_, success: true });
  console.log(`${name}: OK`);
  return data;
}
// EL USUARIO ACEPTA EN LA VENTANA DE NEXUS; MIENTRAS NO RESPONDA, EL SERVIDOR CONTESTA "pending" Y SE VUELVE A LLAMAR
async function authorize() {
  console.log('Accept the access request in the Nexus window.');
  for (let attempt = 0; attempt < 20; attempt++) {
    const result = await client.callTool({ name: 'nexus_connect', arguments: IDENTITY });
    if (!result.isError) return result.structuredContent.data;
    const text = result.content?.[0]?.text ?? '';
    if (!text.includes('pending')) throw new Error(text);
  }
  throw new Error('The user did not answer the Nexus dialog');
}
async function completed(job, timeout = 120000) {
  const until = Date.now() + timeout;
  while (Date.now() < until) {
    const result = await client.callTool({ name: 'nexus_job', arguments: { id: job.id } });
    assert.ok(!result.isError, result.content?.[0]?.text);
    const value = result.structuredContent.data;
    if (value.state === 'failed') throw new Error(`${job.name}: ${value.error}`);
    if (value.state === 'completed' || value.state === 'cancelled') return value;
    await pause(250);
  }
  throw new Error(`Job timed out: ${job.id}`);
}
try {
  await client.connect(new StreamableHTTPClientTransport(new URL('http://127.0.0.1:1032/mcp')));
  const list = await client.listTools();
  assert.deepEqual(list.tools.map(tool => tool.name).sort(), TOOLS);
  evidence.tools = list.tools.map(tool => tool.name);
  console.log(`initialize + tools/list: ${list.tools.length} tools`);
  const refused = await client.callTool({ name: 'nexus_status', arguments: {} });
  assert.equal(refused.isError, true);
  assert.match(refused.content[0].text, /nexus_connect/);
  const grant = await authorize();
  assert.match(grant.token, /^[0-9a-f]{64}$/);
  evidence.grant = { ...grant, token: undefined };
  console.log('nexus_connect: authorized');
  const status = await call('nexus_status', { detail: true });
  assert.ok(status.adapters.nics.length > 0);
  const report = await call('nexus_results', { section: 'all' });
  assert.ok(report.meta);
  const count = (await call('nexus_settings', { section: 'ping', keys: ['ping.count'] })).ping['ping.count'].value;
  const window = await call('nexus_window');
  assert.match(window.title, /Nexus/);
  const ping = await completed(await call('nexus_ping', { host: '127.0.0.1', count: 3, intervalMs: 200, timeoutMs: 500 }));
  assert.equal(ping.result.sent, 3);
  assert.equal(ping.result.received, 3);
  assert.equal(typeof ping.result.averageMs, 'number');
  evidence.ping = ping.result;
  const trace = await completed(await call('nexus_traceroute', { host: '127.0.0.1', maxHops: 2 }));
  assert.ok(trace.result.legs.at(-1).hops.length >= 1);
  evidence.trace = trace.result;
  for (const kind of ['dns', 'wifi', 'proxy', 'services', 'pmtu', 'wan']) {
    const job = await completed(await call('nexus_evaluate', { kind }));
    assert.equal(job.state, 'completed');
    evidence.checks.push({ evaluation: kind, state: job.state });
  }
  const cancelled = await call('nexus_ping', { host: '127.0.0.1', count: 100, intervalMs: 1000 });
  await call('nexus_job', { id: cancelled.id, cancel: true });
  assert.equal((await completed(cancelled)).state, 'cancelled');
  const invalid = await client.callTool({ name: 'nexus_configure', arguments: { values: { 'ping.count': -1 } } });
  assert.equal(invalid.isError, true);
  try {
    const changed = await call('nexus_configure', { values: { 'ping.count': count === 4 ? 5 : 4 }, persist: false });
    assert.notEqual(changed.settings.ping['ping.count'].value, count);
  } finally {
    await call('nexus_configure', { values: { 'ping.count': count }, persist: false });
  }
  const primary = status.adapters.primary ?? status.adapters.nics[0];
  await call('nexus_adapter', { action: 'inspect', guid: primary.guid });
  const driver = await completed(await call('nexus_adapter', { action: 'driver', guid: primary.guid }));
  assert.ok(driver.result.settings.length > 0);
  evidence.driverSettings = driver.result.settings.length;
  await call('nexus_load', { action: 'plans' });
  try {
    assert.equal((await call('nexus_mode', { mode: 'load' })).mode, 'load');
    assert.equal((await call('nexus_load', { action: 'status' })).running, false);
    await call('nexus_load', { action: 'stop' });
  } finally { await call('nexus_mode', { mode: 'diagnosis' }); }
  await call('nexus_window', { action: 'minimize' });
  await call('nexus_window', { action: 'show' });
  // EL TOKEN REABRE OTRA SESION SIN DIALOGO
  const again = new Client({ name: 'nexus-live-verification', version: '1.0.0' });
  await again.connect(new StreamableHTTPClientTransport(new URL('http://127.0.0.1:1032/mcp'), {
    requestInit: { headers: { Authorization: `Bearer ${grant.token}` } },
  }));
  try {
    const reused = await again.callTool({ name: 'nexus_window', arguments: {} });
    assert.equal(reused.isError, false, reused.content?.[0]?.text);
  } finally { await again.close(); }
  evidence.success = true;
} finally {
  await client.close();
  await mkdir('build/reports/mcp', { recursive: true });
  await writeFile('build/reports/mcp/live.json', JSON.stringify(evidence, null, 2));
}
