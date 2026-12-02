import { writeFile, mkdir } from 'node:fs/promises';
import assert from 'node:assert/strict';

const adapter = process.argv[2], address = process.argv[3];
if (!adapter || !address) throw new Error('Usage: node src/test/mcp/vpn.mjs <vpn-adapter-guid-or-name> <observed-device-ip>');
let sequence = 0, session = null;
const evidence = { at: new Date().toISOString(), adapter, address };
// SESION STREAMABLE HTTP A MANO: initialize ENTREGA Mcp-Session-Id Y CADA PETICION POSTERIOR LO DEVUELVE
async function rpc(method, params) {
  const headers = { Accept: 'application/json, text/event-stream', 'Content-Type': 'application/json' };
  if (session) headers['Mcp-Session-Id'] = session;
  const response = await fetch('http://127.0.0.1:1032/mcp', {
    method: 'POST', headers, body: JSON.stringify({ jsonrpc: '2.0', id: ++sequence, method, params }), signal: AbortSignal.timeout(45000),
  });
  if (!response.ok) throw new Error(`HTTP ${response.status} for ${method}`);
  session = response.headers.get('mcp-session-id') ?? session;
  const message = await response.json();
  if (message.error) throw new Error(JSON.stringify(message.error));
  return message.result;
}
async function call(name, args = {}) {
  const response = await rpc('tools/call', { name, arguments: args });
  if (response.isError) throw new Error(response.content?.[0]?.text);
  assert.ok(JSON.stringify(response.structuredContent).length < 8000, `${name} response is too large`);
  return response.structuredContent;
}
async function authorize() {
  console.log('Accept the access request in NeXus (read access is enough).');
  for (let attempt = 0; attempt < 20; attempt++) {
    const response = await rpc('tools/call', { name: 'nexus_connect', arguments: { harness: 'nexus-vpn-verification', model: `node ${process.version}`,
      workspace: process.cwd(), access: 'read' } });
    if (!response.isError) return response.structuredContent;
    const text = response.content?.[0]?.text ?? '';
    if (!text.includes('pending')) throw new Error(text);
  }
  throw new Error('The user did not answer the NeXus dialog');
}
async function completed(start) {
  const job = start.state === 'running' ? await call('nexus_job', { id: start.id, waitS: 25 }) : start;
  const finished = job.state === 'running' ? await call('nexus_job', { id: start.id, waitS: 25 }) : job;
  assert.equal(finished.state, 'completed', finished.error || 'Job did not finish');
  return finished;
}
try {
  const initialized = await rpc('initialize', { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'nexus-vpn-verification', version: '2.0.0' } });
  assert.equal(initialized.serverInfo.name, 'nexus');
  assert.ok(session, 'NeXus did not assign a session');
  evidence.tools = (await rpc('tools/list', {})).tools.map(tool => tool.name);
  evidence.grant = { ...(await authorize()), token: undefined };
  assert.equal(evidence.grant.access, 'read');
  evidence.overview = await call('nexus_overview');
  evidence.adapter = await call('nexus_adapter', { adapter });
  evidence.routes = await call('nexus_routes', { adapter, limit: 50 });
  evidence.neighbors = await call('nexus_neighbors', { adapter, limit: 5 });
  evidence.counters = await call('nexus_adapter', { adapter, section: 'counters' });
  evidence.vpns = await call('nexus_vpns');
  const settings = await call('nexus_settings', { keys: ['vpn.networks', 'traceroute.host'] });
  assert.deepEqual(settings.settings.map(row => row.id), ['traceroute.host', 'vpn.networks']);
  evidence.identification = await completed(await call('nexus_device_identify', { device: address, waitS: 25 }));
  evidence.scopedPing = await completed(await call('nexus_ping', { host: address, adapter, count: 3, timeoutMs: 1200, intervalMs: 300, waitS: 10 }));
  evidence.autoPing = await completed(await call('nexus_ping', { host: address, count: 3, timeoutMs: 1200, intervalMs: 300, waitS: 10 }));
  evidence.trace = await completed(await call('nexus_traceroute', { host: '1.1.1.1', adapter, maxHops: 12, resolveNames: false, waitS: 25 }));
  assert.deepEqual(evidence.trace.result.legs.map(leg => leg.kind), ['carrier', 'tunnel']);
  assert.notEqual(evidence.trace.result.legs[0].source, evidence.trace.result.legs[1].source);
  evidence.wan = await call('nexus_wan', { adapter });
  evidence.networks = await call('nexus_networks', { adapter });
  const first = await call('nexus_devices', { adapter, limit: 1 });
  assert.ok(first.items.length <= 1);
  if (first.next) {
    const next = await call('nexus_devices', { adapter, limit: 1, cursor: first.next });
    if (first.revision === next.revision) assert.notEqual(first.items[0].id, next.items[0].id);
  }
  evidence.device = await call('nexus_device', { device: address });
  evidence.section = await call('nexus_result', { test: 'trace' });
  const refused = await rpc('tools/call', { name: 'nexus_vpn_set', arguments: { action: 'disconnect', name: 'any' } });
  assert.equal(refused.isError, true, 'a read grant cannot change VPNs');
  console.log(JSON.stringify({ tools: evidence.tools.length, identification: evidence.identification.result,
    scopedReceived: evidence.scopedPing.result.received, autoReceived: evidence.autoPing.result.received,
    devices: first.total, legs: evidence.trace.result.legs.map(leg => ({ kind: leg.kind, source: leg.source, target: leg.target, hops: leg.hops.length })) }, null, 2));
} finally {
  await mkdir('build/reports/vpn-mcp', { recursive: true });
  await writeFile('build/reports/vpn-mcp/after.json', JSON.stringify(evidence, null, 2));
}
