import assert from 'node:assert/strict';
import http from 'node:http';
import { chmod, mkdtemp, mkdir, lstat, readFile, readdir, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { startBroker } from './broker.mjs';

const origin = 'https://settings.example.invalid:62443';
const secret = 'synthetic credential for test only';
const server = {
  alias: 'nas', host: 'nas.example.invalid', port: 22, username: 'reader',
  fingerprint: `SHA256:${'A'.repeat(43)}`, auth: 'password', secret,
};
const { secret: _, ...metadata } = server;
const publicServer = { ...metadata, credentialConfigured: true };

async function fixture(t, overrides = {}) {
  const root = await mkdtemp(join(tmpdir(), 'jiu-broker-'));
  let service;
  t.after(async () => {
    await service?.close();
    await rm(root, { recursive: true, force: true });
  });
  for (const name of ['state', 'admin', 'model']) await mkdir(join(root, name), { mode: 0o700 });
  const options = {
    storePath: join(root, 'state', 'servers.json'),
    adminSocket: join(root, 'admin', 'broker.sock'),
    modelSocket: join(root, 'model', 'broker.sock'),
    adminOrigins: [origin],
    probe: async () => { throw new Error('No SSH allowed in this fixture.'); },
    ...overrides,
  };
  return {
    root, options,
    async start() { service = await startBroker(options); return service; },
    async stop() { await service.close(); service = undefined; },
    admin: (...args) => request(options.adminSocket, ...args),
    model: (...args) => request(options.modelSocket, ...args),
  };
}

function request(socketPath, method, path, body, headers = {}) {
  const payload = typeof body === 'string' ? body : body === undefined ? undefined : JSON.stringify(body);
  const framing = payload === undefined || headers['transfer-encoding'] ? {} : { 'content-length': Buffer.byteLength(payload) };
  return new Promise((resolve, reject) => {
    const req = http.request({ socketPath, method, path, headers: {
      ...(payload === undefined ? {} : { 'content-type': 'application/json' }),
      ...framing,
      ...headers,
    } }, res => {
      const chunks = [];
      res.on('data', data => chunks.push(data));
      res.on('error', reject);
      res.on('end', () => {
        try {
          const text = Buffer.concat(chunks).toString();
          resolve({ status: res.statusCode, data: JSON.parse(text), text, headers: res.headers });
        } catch (error) { reject(error); }
      });
    });
    req.setTimeout(3000, () => req.destroy(new Error('Test HTTP timeout.')));
    req.on('error', reject);
    req.end(payload);
  });
}

const sameOrigin = { origin, host: new URL(origin).host };

test('admin upserts write-only credentials, persists privately across restart, and deletes by alias', async t => {
  const f = await fixture(t);
  await f.start();
  assert.deepEqual((await f.admin('GET', '/servers')).data, { ok: true, servers: [] });
  const added = await f.admin('POST', '/servers', server, sameOrigin);
  assert.equal(added.status, 201);
  assert.deepEqual(added.data, { ok: true, server: publicServer });
  assert.ok(!added.text.includes(secret));
  assert.equal((await lstat(f.options.storePath)).mode & 0o777, 0o600);
  assert.equal(JSON.parse(await readFile(f.options.storePath, 'utf8')).servers[0].secret, secret);
  assert.equal((await f.admin('POST', '/servers', { ...metadata, port: 2222 }, sameOrigin)).status, 400);
  assert.equal((await f.admin('POST', '/servers', metadata, sameOrigin)).status, 200);
  const rotated = 'replacement synthetic credential';
  const update = await f.admin('POST', '/servers', { ...metadata, port: 2222, secret: rotated }, sameOrigin);
  assert.equal(update.status, 200);
  await f.stop();
  await f.start();
  const saved = await f.admin('GET', '/servers');
  assert.equal(saved.headers['cache-control'], 'no-store');
  assert.deepEqual(saved.data, { ok: true, servers: [{ ...publicServer, port: 2222 }] });
  assert.equal(JSON.parse(await readFile(f.options.storePath, 'utf8')).servers[0].secret, rotated);
  assert.deepEqual((await f.admin('DELETE', '/servers/nas', undefined, sameOrigin)).data, { ok: true });
  assert.equal((await f.admin('DELETE', '/servers/nas', undefined, sameOrigin)).status, 404);
  assert.deepEqual((await f.admin('GET', '/servers')).data.servers, []);
});

test('admin writes require one exact allowed Origin matching Host', async t => {
  const other = 'https://other.example.invalid';
  const f = await fixture(t, { adminOrigins: [origin, other] });
  await f.start();
  for (const supplied of [undefined, 'null', `${origin}/`, `${origin}.other.invalid`, other, [origin, origin]]) {
    const headers = { host: sameOrigin.host, 'x-forwarded-host': new URL(other).host };
    if (supplied !== undefined) headers.origin = supplied;
    assert.equal((await f.admin('POST', '/servers', server, headers)).status, 403);
  }
  assert.equal((await f.admin('POST', '/servers', server, sameOrigin)).status, 201);
  assert.equal((await f.admin('DELETE', '/servers/nas')).status, 403);
  assert.equal((await f.admin('POST', '/test', { alias: 'nas' })).status, 403);
});

test('model socket sees only aliases and numeric disk results; admin and model routes stay separate', async t => {
  const calls = [];
  const f = await fixture(t, { probe: async (record, action) => {
    calls.push([record.alias, action]);
    assert.equal(record.secret, secret);
    return { ok: true, rootTotalKiB: 1024, rootAvailableKiB: 256, output: secret };
  } });
  await f.start();
  assert.equal((await f.admin('POST', '/servers', server, sameOrigin)).status, 201);
  assert.deepEqual((await f.model('GET', '/aliases')).data, { ok: true, aliases: ['nas'] });
  for (const [method, path] of [['GET', '/servers'], ['POST', '/servers'], ['POST', '/test'], ['DELETE', '/servers/nas']]) {
    assert.equal((await f.model(method, path, undefined, sameOrigin)).status, 404);
  }
  assert.equal((await f.admin('GET', '/aliases')).status, 404);
  assert.equal((await f.admin('POST', '/disk', { alias: 'nas' }, sameOrigin)).status, 404);
  assert.equal((await f.model('POST', '/disk', { alias: 'nas', command: 'not allowed' })).status, 400);
  assert.equal((await f.model('POST', '/disk', { alias: 'unknown' })).status, 404);
  assert.equal((await f.model('POST', '/disk', { alias: 'nas', path: '/not-allowed' })).status, 400);
  assert.deepEqual(calls, []);
  assert.deepEqual((await f.admin('POST', '/test', { alias: 'nas' }, sameOrigin)).data, { ok: true, alias: 'nas' });
  assert.deepEqual((await f.model('POST', '/disk', { alias: 'nas' })).data,
    { ok: true, alias: 'nas', rootTotalKiB: 1024, rootAvailableKiB: 256 });
  assert.deepEqual(calls, [['nas', 'connect'], ['nas', 'disk']]);
});

test('probe errors and invalid numeric data are not returned to clients', async t => {
  const f = await fixture(t, { probe: async (_, action) => {
    if (action === 'connect') throw Error(secret);
    return { rootTotalKiB: 1, rootAvailableKiB: 10, secret };
  } });
  await f.start();
  await f.admin('POST', '/servers', server, sameOrigin);
  const connect = await f.admin('POST', '/test', { alias: 'nas' }, sameOrigin);
  const disk = await f.model('POST', '/disk', { alias: 'nas' });
  assert.equal(connect.status, 502);
  assert.equal(disk.status, 502);
  assert.ok(!connect.text.includes(secret));
  assert.ok(!disk.text.includes(secret));
});

test('rejects malformed or oversized JSON and noncanonical request paths', async t => {
  const f = await fixture(t);
  await f.start();
  assert.equal((await f.admin('POST', '/servers', '{', sameOrigin)).status, 400);
  assert.equal((await f.admin('POST', '/servers', server, { ...sameOrigin, 'content-type': 'text/plain' })).status, 415);
  for (const framing of [{}, { 'transfer-encoding': 'chunked' }]) {
    assert.equal((await f.admin('POST', '/servers', 'x'.repeat(128 * 1024), { ...sameOrigin, ...framing })).status, 413);
  }
  for (const path of ['/servers/', '/servers?v=1', '//servers', '/admin/servers', '/test/../servers', '/%73ervers']) {
    assert.equal((await f.admin('GET', path)).status, 404);
  }
  assert.equal((await f.admin('DELETE', '/servers/n%61s', undefined, sameOrigin)).status, 404);
  assert.equal((await f.admin('DELETE', '/servers/nas', {}, sameOrigin)).status, 400);
  assert.deepEqual((await f.admin('GET', '/servers')).data.servers, []);
});

test('rejects unsafe credential files and directories without reading or replacing them', async t => {
  const f = await fixture(t);
  const { storePath } = f.options;
  const other = join(f.root, 'decoy');
  await writeFile(other, 'synthetic decoy', { mode: 0o600 });
  await symlink(other, storePath);
  await assert.rejects(f.start(), /safely loaded/);
  assert.equal(await readFile(other, 'utf8'), 'synthetic decoy');
  await rm(storePath);
  await writeFile(storePath, '{"version":1,"servers":[]}', { mode: 0o600 });
  await chmod(storePath, 0o640);
  await assert.rejects(f.start(), /safely loaded/);
  await chmod(storePath, 0o600);
  await writeFile(storePath, JSON.stringify({ version: 1, servers: [server, server] }));
  await assert.rejects(f.start(), /safely loaded/);
  await chmod(join(f.root, 'state'), 0o750);
  await assert.rejects(f.start(), /Unsafe broker directory/);
});

test('socket permissions are private by default and partial startup preserves occupied paths', async t => {
  const f = await fixture(t);
  await writeFile(f.options.modelSocket, 'occupied');
  await assert.rejects(f.start(), /could not be safely bound/);
  assert.equal(await readFile(f.options.modelSocket, 'utf8'), 'occupied');
  await assert.rejects(lstat(f.options.adminSocket), { code: 'ENOENT' });
  await rm(f.options.modelSocket);
  await f.start();
  for (const path of [f.options.adminSocket, f.options.modelSocket]) {
    const stat = await lstat(path);
    assert.equal(stat.isSocket(), true);
    assert.equal(stat.mode & 0o7777, 0o600);
    assert.equal(stat.uid, process.geteuid());
  }
  await assert.rejects(startBroker(f.options), /could not be safely bound/);
  await assert.rejects(startBroker({ ...f.options, adminGid: 1001, modelGid: 1001 }), /Socket groups must differ/);
  await f.stop();
  for (const path of [f.options.adminSocket, f.options.modelSocket]) {
    await assert.rejects(lstat(path), { code: 'ENOENT' });
  }
});

test('concurrent writes preserve all records and leave no temporary files', async t => {
  const f = await fixture(t);
  await f.start();
  const aliases = Array.from({ length: 12 }, (_, i) => `nas-${i}`).sort();
  const responses = await Promise.all(aliases.map(alias => f.admin('POST', '/servers', { ...server, alias }, sameOrigin)));
  assert.ok(responses.every(({ status }) => status === 201));
  assert.deepEqual((await f.model('GET', '/aliases')).data.aliases, aliases);
  assert.deepEqual(await readdir(join(f.root, 'state')), ['servers.json']);
  await f.stop();
  await f.start();
  assert.deepEqual((await f.model('GET', '/aliases')).data.aliases, aliases);
});

test('model probes are bounded without using the admin probe slots', async t => {
  const blocked = Promise.withResolvers();
  const saturated = Promise.withResolvers();
  let active = 0;
  const f = await fixture(t, { probe: async (_, action) => {
    if (action === 'connect') return { ok: true };
    if (++active === 4) saturated.resolve();
    await blocked.promise;
    return { rootTotalKiB: 100, rootAvailableKiB: 0 };
  } });
  await f.start();
  await f.admin('POST', '/servers', server, sameOrigin);
  const requests = Array.from({ length: 4 }, () => f.model('POST', '/disk', { alias: 'nas' }));
  try {
    await Promise.race([saturated.promise, Promise.race(requests).then(() => assert.fail('A probe did not wait.'))]);
    assert.equal((await f.model('POST', '/disk', { alias: 'nas' })).status, 429);
    assert.equal((await f.admin('POST', '/test', { alias: 'nas' }, sameOrigin)).status, 200);
  } finally { blocked.resolve(); }
  assert.ok((await Promise.all(requests)).every(({ status }) => status === 200));
});
