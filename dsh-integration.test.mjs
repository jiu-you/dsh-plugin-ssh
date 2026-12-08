import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { runInNewContext } from 'node:vm';

test('native tools send only the two fixed probe requests over a Unix socket', async (t) => {
  const { createProbeTools } = await import('./host.mjs');
  const dir = await mkdtemp(join(tmpdir(), 'jiu-probe-'));
  const socket = join(dir, 'probe.sock');
  const requests = [];
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks).toString();
    requests.push([req.method, req.url, body]);
    res.setHeader('content-type', 'application/json');
    if (req.url === '/aliases') {
      res.end(JSON.stringify({ aliases: ['nas'], secret: 'do-not-pass-through' }));
    } else if (JSON.parse(body).alias === 'nas') {
      res.end(JSON.stringify({ rootTotalKiB: 1000, rootAvailableKiB: 400, secret: 'do-not-pass-through' }));
    } else {
      res.statusCode = 404;
      res.end(JSON.stringify({ error: 'do-not-pass-through' }));
    }
  }).listen(socket);
  t.after(async () => {
    await new Promise(resolve => server.close(resolve));
    await rm(dir, { recursive: true });
  });
  await once(server, 'listening');
  const [list, disk] = createProbeTools(socket);
  assert.deepEqual([list.name, disk.name], ['jiu_ssh_list_aliases', 'jiu_ssh_disk']);
  assert.deepEqual(await list.execute({}, {}), { aliases: ['nas'] });
  assert.deepEqual(await disk.execute({ alias: 'nas' }, {}), { alias: 'nas', rootTotalKiB: 1000, rootAvailableKiB: 400 });
  await assert.rejects(disk.execute({ alias: 'nas', command: 'id' }, {}), /alias/i);
  await assert.rejects(disk.execute({ alias: 'nas\n' }, {}), /alias/i);
  await assert.rejects(list.execute({ path: '/servers' }, {}), /argument/i);
  await assert.rejects(disk.execute({ alias: 'missing' }, {}), { message: 'Unknown SSH alias.' });
  assert.deepEqual(requests, [
    ['GET', '/aliases', ''],
    ['POST', '/disk', '{"alias":"nas"}'],
    ['POST', '/disk', '{"alias":"missing"}'],
  ]);
});

test('browser factory registers a native Settings section', async () => {
  let registration;
  await loadClient({ createElement() {} }, (options, component) => { registration = [options, component]; });
  assert.equal(registration[0].name, 'settings.section');
  assert.equal(registration[0].id, 'jiu-ssh');
  assert.equal(registration[0].label(), 'SSH Servers');
  assert.equal(typeof registration[1], 'function');
});

async function loadClient(react, register, globals = {}) {
  const code = await readFile(new URL('./client.js', import.meta.url), 'utf8');
  let module;
  runInNewContext(code, { ...globals, window: { __ModuleLoader__: { load({ id, factory }) {
    assert.equal(id, 'dsh-plugin-jiu-ssh');
    module = factory(specifier => {
      assert.equal(specifier, 'react');
      return react;
    });
  } } } });
  assert.equal(module.inject.join(','), 'slots');
  module.apply({ slots: { register, inject(slot, apply) {
    assert.equal(slot, 'settings.section');
    return apply();
  } } });
}
