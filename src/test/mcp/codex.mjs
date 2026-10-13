import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import assert from 'node:assert/strict';

const TOOLS = ['nexus_adapter', 'nexus_configure', 'nexus_connect', 'nexus_device', 'nexus_evaluate', 'nexus_job', 'nexus_load', 'nexus_mode',
  'nexus_network', 'nexus_ping', 'nexus_results', 'nexus_settings', 'nexus_status', 'nexus_traceroute', 'nexus_window'];
const executable = process.argv[2];
if (!executable) throw new Error('Pass the absolute path to codex.exe');
const configuration = await readFile(join(process.env.CODEX_HOME || join(process.env.USERPROFILE, '.codex'), 'config.toml'), 'utf8');
const configured = [...configuration.matchAll(/^\[mcp_servers\.([\w-]+)\]$/gm)].map(match => match[1]);
const overrides = configured.filter(name => name !== 'nexus').flatMap(name => ['-c', `mcp_servers.${name}.enabled=false`]);
const child = spawn(executable, ['app-server', '--stdio', ...overrides], { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
const pending = new Map();
let next = 0;
let diagnostics = '';
child.stderr.on('data', data => { diagnostics = (diagnostics + data.toString()).slice(-4000); });
child.on('exit', code => {
  for (const waiter of pending.values()) { clearTimeout(waiter.timeout); waiter.reject(new Error(`Codex exited (${code}): ${diagnostics}`)); }
  pending.clear();
});
const lines = createInterface({ input: child.stdout });
lines.on('line', line => {
  let message;
  try { message = JSON.parse(line); } catch { return; }
  const waiter = pending.get(message.id);
  if (!waiter) return;
  pending.delete(message.id);
  clearTimeout(waiter.timeout);
  if (message.error) waiter.reject(new Error(JSON.stringify(message.error)));
  else waiter.resolve(message.result);
});
function request(method, params) {
  return new Promise((resolve, reject) => {
    const id = ++next;
    const timeout = setTimeout(() => { pending.delete(id); reject(new Error(`Timed out: ${method}: ${diagnostics}`)); }, 45000);
    pending.set(id, { resolve, reject, timeout });
    child.stdin.write(JSON.stringify({ id, method, params }) + '\n');
  });
}
try {
  await request('initialize', { clientInfo: { name: 'nexus-integration-test', version: '1.0.0' }, capabilities: { experimentalApi: true } });
  child.stdin.write(JSON.stringify({ method: 'initialized', params: {} }) + '\n');
  const servers = await request('mcpServerStatus/list', {});
  const nexus = servers.data.find(server => server.name === 'nexus');
  assert.ok(nexus, 'Codex did not discover Nexus');
  const names = Object.keys(nexus.tools ?? {});
  assert.equal(names.length, TOOLS.length, `Unexpected Codex tool count: ${names.length}`);
  for (const tool of TOOLS) assert.ok(names.some(name => name.endsWith(tool)), `Codex is missing ${tool}`);
  const result = { at: new Date().toISOString(), server: nexus.name, tools: names, success: true };
  await mkdir('build/reports/mcp', { recursive: true });
  await writeFile('build/reports/mcp/codex.json', JSON.stringify(result, null, 2));
  console.log(`Codex app-server connected to Nexus and discovered ${names.length} MCP tools.`);
} finally {
  lines.close();
  child.stdin.end();
  child.kill();
}
