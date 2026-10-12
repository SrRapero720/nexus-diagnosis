import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import assert from 'node:assert/strict';

const token = (await readFile(join(process.env.APPDATA, 'nexus-diagnosis', '.nexus-mcp', 'token'), 'utf8')).trim();
const guid = process.argv[2], address = process.argv[3];
if (!guid || !address) throw new Error('Usage: node src/test/mcp/vpn.mjs <adapter-guid> <observed-device-ip>');
let sequence = 0;
const evidence = { at: new Date().toISOString(), guid, address };
async function rpc(method, params) {
  const response = await fetch('http://127.0.0.1:1032/mcp', {
    method: 'POST', headers: { Authorization: `Bearer ${token}`, Accept: 'application/json, text/event-stream', 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: ++sequence, method, params }), signal: AbortSignal.timeout(15000),
  });
  const message = await response.json();
  if (message.error) throw new Error(JSON.stringify(message.error));
  return message.result;
}
async function call(name, args = {}) {
  const response = await rpc('tools/call', { name, arguments: args });
  if (response.isError) throw new Error(response.content?.[0]?.text);
  return response.structuredContent?.data ?? JSON.parse(response.content[0].text).data;
}
async function completed(start) {
  const deadline = Date.now() + 90000;
  let job = start;
  while (['running', 'cancelling'].includes(job.state) && Date.now() < deadline) {
    await new Promise(resolve => setTimeout(resolve, 400));
    job = await call('nexus_job', { id: start.id });
  }
  assert.equal(job.state, 'completed', job.error || 'Job did not finish');
  return job;
}
try {
  evidence.tools = (await rpc('tools/list', {})).tools.map(tool => tool.name);
  assert.ok(evidence.tools.includes('nexus_network') && evidence.tools.includes('nexus_device'));
  evidence.status = await call('nexus_status');
  assert.ok(JSON.stringify(evidence.status).length < 16000);
  evidence.adapter = await call('nexus_network', { view: 'adapters', guid, detail: true, limit: 1 });
  assert.equal(evidence.adapter.items.length, 1);
  assert.equal(evidence.adapter.items[0].guid, guid);
  evidence.routes = await call('nexus_network', { view: 'routes', guid, limit: 200 });
  evidence.tunnels = await call('nexus_network', { view: 'tunnels', guid });
  evidence.rawViews = {};
  for (const view of ['neighbors', 'paths', 'interfaces', 'counters']) {
    const result = await call('nexus_network', { view, guid, limit: 2 });
    assert.ok(result.items.length <= 2);
    evidence.rawViews[view] = result;
  }
  const vpnSettings = await call('nexus_settings', { section: 'vpn', keys: ['vpn.networks'] });
  assert.deepEqual(Object.keys(vpnSettings), ['vpn']);
  assert.deepEqual(Object.keys(vpnSettings.vpn), ['vpn.networks']);
  const traceSettings = await call('nexus_settings', { section: 'traceroute', keys: ['traceroute.host'] });
  assert.deepEqual(Object.keys(traceSettings), ['traceroute']);
  assert.equal(typeof traceSettings.traceroute['traceroute.host'].value, 'string');
  evidence.settings = { ...vpnSettings, ...traceSettings };
  evidence.identification = await completed(await call('nexus_device', { action: 'identify', guid, address }));
  evidence.scopedPing = await completed(await call('nexus_ping', { host: address, guid, count: 3, timeoutMs: 1200, intervalMs: 300 }));
  evidence.autoPing = await completed(await call('nexus_ping', { host: address, count: 3, timeoutMs: 1200, intervalMs: 300 }));
  evidence.trace = await completed(await call('nexus_traceroute', { host: '1.1.1.1', guid, maxHops: 12, resolveNames: false }));
  assert.deepEqual(evidence.trace.result.legs.map(leg => leg.kind), ['carrier', 'tunnel']);
  assert.notEqual(evidence.trace.result.legs[0].source, evidence.trace.result.legs[1].source);
  evidence.wans = await call('nexus_network', { view: 'wans', guid });
  evidence.networks = await call('nexus_network', { view: 'networks', guid });
  evidence.devices = await call('nexus_network', { view: 'devices', guid, limit: 200, detail: true });
  const first = await call('nexus_network', { view: 'devices', guid, limit: 1 });
  assert.ok(first.items.length <= 1);
  if (first.nextOffset !== null) {
    const next = await call('nexus_network', { view: 'devices', guid, limit: 1, offset: first.nextOffset });
    if (first.revision === next.revision) assert.notEqual(first.items[0].id, next.items[0].id);
  }
  evidence.section = await call('nexus_results', { section: 'trace' });
  assert.equal(evidence.section.section, 'trace');
  console.log(JSON.stringify({ tools: evidence.tools.length, name: evidence.identification.result.hostname,
    mac: evidence.identification.result.reportedMac, addresses: evidence.identification.result.addresses,
    scopedReceived: evidence.scopedPing.result.received, autoReceived: evidence.autoPing.result.received,
    publicExits: evidence.wans.total, devices: evidence.devices.total,
    legs: evidence.trace.result.legs.map(leg => ({ kind: leg.kind, source: leg.source, target: leg.target, hops: leg.hops.length })) }, null, 2));
} finally {
  await mkdir('build/reports/vpn-mcp', { recursive: true });
  await writeFile('build/reports/vpn-mcp/after.json', JSON.stringify(evidence, null, 2));
}
