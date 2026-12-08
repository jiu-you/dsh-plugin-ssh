// Run as a dedicated non-root service account, not as DSH or the HTTP proxy.
// The admin socket is trusted ingress: the proxy MUST require Basic auth for
// every route, preserve the browser Origin, pass the canonical public Host,
// and enforce exact same-origin writes. Never expose the model socket over HTTP.
import { randomUUID } from 'node:crypto';
import { constants as fs } from 'node:fs';
import { chmod, chown, lstat, open, realpath, rename, unlink } from 'node:fs/promises';
import { createServer } from 'node:http';
import { basename, dirname, isAbsolute, join, normalize as normalizePath, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { normalize, publicRecord } from './core.mjs';
import { sshProbe } from './ssh-transport.mjs';

const MAX_BODY = 100 * 1024; // 16 KiB secret with up to 6x JSON escaping, plus metadata.
const MAX_SERVERS = 128;
const MAX_STORE = 16 * 1024 * 1024;
const MAX_PROBES_PER_SOCKET = 4;
const REQUIRED_FIELDS = ['alias', 'host', 'port', 'username', 'fingerprint', 'auth'];
const RECORD_FIELDS = [...REQUIRED_FIELDS, 'secret'];
const ALIAS = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/;
const utf8 = new TextDecoder('utf-8', { fatal: true });

class RequestError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function fields(value, required, allowed = required) {
  return !!value && typeof value === 'object' && !Array.isArray(value) &&
    required.every(key => Object.hasOwn(value, key)) && Object.keys(value).every(key => allowed.includes(key));
}

function json(res, status, value) {
  const payload = JSON.stringify(value);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(payload),
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'connection': 'close',
  });
  res.end(payload);
}

async function body(req) {
  if (!/^application\/json(?:\s*;\s*charset\s*=\s*utf-8)?$/i.test(req.headers['content-type'] ?? '') ||
      req.headers['content-encoding'] !== undefined) throw new RequestError(415, 'Expected UTF-8 JSON.');
  if (Number(req.headers['content-length']) > MAX_BODY) throw new RequestError(413, 'Request too large.');
  const chunks = [];
  let length = 0;
  // Do not destroy the stream before returning a 413 for chunked requests.
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    length += chunk.length;
    if (length > MAX_BODY) throw new RequestError(413, 'Request too large.');
    chunks.push(chunk);
  }
  try { return JSON.parse(utf8.decode(Buffer.concat(chunks, length))); }
  catch { throw new RequestError(400, 'Invalid JSON.'); }
}

function empty(req) {
  if (Number(req.headers['content-length']) > 0 || req.headers['transfer-encoding'] !== undefined) {
    throw new RequestError(400, 'Request body not allowed.');
  }
}

function requireOrigin(req, origins) {
  const { origin, host } = req.headersDistinct;
  if (origin?.length !== 1 || host?.length !== 1 || !origins.has(origin[0]) ||
      origin[0] !== `https://${host[0]}`) throw new RequestError(403, 'Origin not allowed.');
}

function checkedOrigins(origins) {
  if (!Array.isArray(origins) || origins.length === 0) throw Error('Configure at least one admin HTTPS origin.');
  for (const value of origins) {
    const parsed = typeof value === 'string' ? URL.parse(value) : null;
    if (parsed?.protocol !== 'https:' || parsed.origin !== value) throw Error('Invalid admin HTTPS origin.');
  }
  return new Set(origins);
}

function absolutePath(path) {
  if (typeof path !== 'string' || !isAbsolute(path) || normalizePath(path) !== path ||
      path.endsWith('/') || /[\0\r\n]/.test(path)) throw Error('Expected a canonical absolute file path.');
}

async function secureParent(path, uid, isStore) {
  const parent = dirname(path);
  if (await realpath(parent) !== parent) throw Error('Broker directories cannot be symlinks.');
  const direct = await lstat(parent);
  if (!direct.isDirectory() || direct.uid !== uid || (isStore ? (direct.mode & 0o7777) !== 0o700 : (direct.mode & 0o022) !== 0)) {
    throw Error('Unsafe broker directory ownership or permissions.');
  }
  for (let dir = dirname(parent); ; dir = dirname(dir)) {
    const stat = await lstat(dir);
    if (!stat.isDirectory() || (stat.uid !== uid && stat.uid !== 0) ||
        ((stat.mode & 0o022) !== 0 && (stat.mode & 0o1000) === 0)) throw Error('Untrusted broker path ancestor.');
    if (dir === '/') break;
  }
}

async function loadStore(path, uid) {
  let file;
  try { file = await open(path, fs.O_RDONLY | fs.O_NOFOLLOW | fs.O_NONBLOCK); }
  catch (error) {
    if (error.code === 'ENOENT') return new Map();
    throw error;
  }
  try {
    const stat = await file.stat();
    if (!stat.isFile() || stat.uid !== uid || stat.nlink !== 1 || (stat.mode & 0o7777) !== 0o600 || stat.size > MAX_STORE) {
      throw Error('Unsafe credential store.');
    }
    const loaded = JSON.parse(utf8.decode(await file.readFile()));
    if (!fields(loaded, ['version', 'servers']) || loaded.version !== 1 ||
        !Array.isArray(loaded.servers) || loaded.servers.length > MAX_SERVERS) throw Error('Invalid credential store.');
    const records = new Map();
    for (const input of loaded.servers) {
      if (!fields(input, RECORD_FIELDS)) throw Error('Invalid credential store.');
      const record = normalize(input);
      if (records.has(record.alias)) throw Error('Duplicate stored alias.');
      records.set(record.alias, record);
    }
    return records;
  } finally { await file.close(); }
}

async function saveStore(path, records, committed) {
  const parent = dirname(path);
  const temp = join(parent, `.${basename(path)}.${randomUUID()}.tmp`);
  const directory = await open(parent, fs.O_RDONLY | fs.O_DIRECTORY);
  try {
    const file = await open(temp, 'wx', 0o600);
    try {
      try {
        await file.chmod(0o600);
        await file.writeFile(`${JSON.stringify({ version: 1, servers: [...records.values()] })}\n`, 'utf8');
        await file.sync();
      } finally { await file.close(); }
      await rename(temp, path);
    } catch (error) {
      await unlink(temp).catch(() => {});
      throw error;
    }
    committed();
    await directory.sync();
  } finally { await directory.close(); }
}

function endpoint(handler) {
  const options = { maxHeaderSize: 8192, headersTimeout: 8000, requestTimeout: 10000, connectionsCheckingInterval: 1000 };
  const listener = createServer(options, (req, res) => {
    void handler(req, res).catch(error => {
      if (!res.destroyed && !res.headersSent) {
        const safe = error instanceof RequestError;
        json(res, safe ? error.status : 500, { ok: false, error: safe ? error.message : 'Broker operation failed.' });
      }
    });
  });
  listener.setTimeout(15000, socket => socket.destroy());
  listener.maxConnections = 32;
  for (const event of ['checkContinue', 'checkExpectation']) {
    listener.on(event, (req, res) => json(res, 417, { ok: false, error: 'HTTP expectation not supported.' }));
  }
  listener.on('connect', (_, socket) => socket.destroy());
  listener.on('upgrade', (_, socket) => socket.destroy());
  return listener;
}

function aliasProbe(getRecords, probe, action) {
  let active = 0;
  return async (req, res) => {
    const input = await body(req);
    if (!fields(input, ['alias']) || typeof input.alias !== 'string' || !ALIAS.test(input.alias)) {
      throw new RequestError(400, 'Expected an alias.');
    }
    const { alias } = input;
    const record = getRecords().get(alias);
    if (!record) throw new RequestError(404, 'Unknown alias.');
    if (active >= MAX_PROBES_PER_SOCKET) throw new RequestError(429, 'Too many SSH probes.');
    let result;
    active++;
    try {
      const output = await probe({ ...record }, action);
      if (action === 'connect') {
        if (output?.ok !== true) throw Error();
        result = { ok: true, alias };
      } else {
        const { rootTotalKiB, rootAvailableKiB } = output;
        if (!Number.isSafeInteger(rootTotalKiB) || !Number.isSafeInteger(rootAvailableKiB) ||
            rootAvailableKiB < 0 || rootTotalKiB < rootAvailableKiB) throw Error();
        result = { ok: true, alias, rootTotalKiB, rootAvailableKiB };
      }
    } catch {
      throw new RequestError(502, action === 'connect' ? 'SSH connection not verified.' : 'SSH disk probe failed.');
    } finally { active--; }
    if (!res.destroyed) json(res, 200, result);
  };
}

async function listen(listener, path, gid, uid) {
  try {
    await lstat(path);
    throw Error('Broker socket path is already occupied.');
  } catch (error) { if (error.code !== 'ENOENT') throw error; }
  await new Promise((resolveListen, rejectListen) => {
    listener.once('error', rejectListen);
    listener.listen(path, () => {
      listener.removeListener('error', rejectListen);
      resolveListen();
    });
  });
  if (gid !== undefined) await chown(path, uid, gid);
  await chmod(path, gid === undefined ? 0o600 : 0o660);
}

function closeListener(listener) {
  if (!listener.listening) return Promise.resolve();
  return new Promise(done => {
    listener.close(done);
    listener.closeAllConnections();
  });
}

export async function startBroker({ storePath, adminSocket, modelSocket, adminOrigins, adminGid, modelGid, probe }) {
  if (process.platform !== 'linux') throw Error('The broker requires Linux Unix socket permissions.');
  const uid = process.geteuid();
  if (typeof probe !== 'function') throw Error('A probe implementation is required.');
  if ((process.umask() & 0o022) !== 0o022) throw Error('Broker umask must deny group and other writes.');
  for (const path of [storePath, adminSocket, modelSocket]) absolutePath(path);
  if ([adminSocket, modelSocket].some(path => Buffer.byteLength(path) > 103)) throw Error('Socket path is too long.');
  if (new Set([storePath, adminSocket, modelSocket].map(dirname)).size !== 3) {
    throw Error('Storage, admin socket and model socket require separate directories.');
  }
  for (const gid of [adminGid, modelGid]) {
    if (gid !== undefined && (!Number.isInteger(gid) || gid <= 0 || gid >= 0xffffffff)) throw Error('Invalid socket GID.');
  }
  if (adminGid !== undefined && adminGid === modelGid) throw Error('Socket groups must differ.');
  const origins = checkedOrigins(adminOrigins);
  await Promise.all([secureParent(storePath, uid, true), secureParent(adminSocket, uid, false), secureParent(modelSocket, uid, false)]);
  let records;
  let ready = false;
  let writes = Promise.resolve();
  function mutate(change) {
    if (!ready) throw new RequestError(503, 'Broker unavailable.');
    const operation = writes.then(async () => {
      const next = new Map(records);
      const result = change(next);
      await saveStore(storePath, next, () => { records = next; });
      return result;
    });
    writes = operation.catch(() => {});
    return operation;
  }

  const testConnection = aliasProbe(() => records, probe, 'connect');
  const diskProbe = aliasProbe(() => records, probe, 'disk');
  const admin = endpoint(async (req, res) => {
    if (!ready) throw new RequestError(503, 'Broker unavailable.');
    if (req.method === 'GET' && req.url === '/servers') {
      empty(req);
      return json(res, 200, { ok: true, servers: [...records.keys()].sort().map(alias => publicRecord(records.get(alias))) });
    }
    if (req.method === 'POST' && req.url === '/servers') {
      requireOrigin(req, origins);
      const input = await body(req);
      if (!fields(input, REQUIRED_FIELDS, RECORD_FIELDS)) throw new RequestError(400, 'Invalid server.');
      const { exists, record } = await mutate(next => {
        const prior = next.get(input.alias);
        const supplied = Object.hasOwn(input, 'secret') ? input.secret : undefined;
        const keep = prior && REQUIRED_FIELDS.every(field => prior[field] === input[field]) &&
          (supplied === undefined || supplied === '');
        let record;
        try { record = normalize({ ...input, secret: keep ? prior.secret : supplied }); }
        catch { throw new RequestError(400, 'Invalid server.'); }
        if (!prior && next.size >= MAX_SERVERS) throw new RequestError(409, 'Server limit reached.');
        next.set(record.alias, record);
        return { exists: !!prior, record };
      });
      return json(res, exists ? 200 : 201, { ok: true, server: publicRecord(record) });
    }
    if (req.method === 'POST' && req.url === '/test') {
      requireOrigin(req, origins);
      return testConnection(req, res);
    }
    const alias = req.url?.startsWith('/servers/') ? req.url.slice('/servers/'.length) : '';
    if (req.method === 'DELETE' && ALIAS.test(alias)) {
      requireOrigin(req, origins);
      empty(req);
      await mutate(next => {
        if (!next.delete(alias)) throw new RequestError(404, 'Unknown alias.');
      });
      return json(res, 200, { ok: true });
    }
    throw new RequestError(404, 'Not found.');
  });
  const model = endpoint(async (req, res) => {
    if (!ready) throw new RequestError(503, 'Broker unavailable.');
    if (req.method === 'GET' && req.url === '/aliases') {
      empty(req);
      return json(res, 200, { ok: true, aliases: [...records.keys()].sort() });
    }
    if (req.method === 'POST' && req.url === '/disk') return diskProbe(req, res);
    throw new RequestError(404, 'Not found.');
  });
  try {
    await listen(admin, adminSocket, adminGid, uid);
    await listen(model, modelSocket, modelGid, uid);
  } catch {
    await Promise.all([closeListener(admin), closeListener(model)]);
    throw Error('Broker sockets could not be safely bound.');
  }
  try { records = await loadStore(storePath, uid); }
  catch {
    await Promise.all([closeListener(admin), closeListener(model)]);
    throw Error('Credential store cannot be safely loaded.');
  }
  ready = true;
  let closing;
  return { close() {
    ready = false;
    return closing ??= writes.then(() => Promise.all([closeListener(admin), closeListener(model)]));
  } };
}

function envGid(value) {
  if (value === undefined) return undefined;
  if (!/^[1-9][0-9]*$/.test(value)) throw Error('Invalid configured socket GID.');
  return Number(value);
}

async function main() {
  if (process.geteuid() === 0) throw Error('Do not run the broker as root.');
  process.umask(0o077);
  const { default: { Client } } = await import('ssh2');
  const env = process.env;
  const broker = await startBroker({
    storePath: env.DSH_JIU_SSH_STORE,
    adminSocket: env.DSH_JIU_SSH_ADMIN_SOCKET,
    modelSocket: env.DSH_JIU_SSH_MODEL_SOCKET,
    adminOrigins: env.DSH_JIU_SSH_ADMIN_ORIGINS?.split(','),
    adminGid: envGid(env.DSH_JIU_SSH_ADMIN_GID),
    modelGid: envGid(env.DSH_JIU_SSH_MODEL_GID),
    probe: (record, action) => sshProbe(Client, record, action),
  });
  function stop() { void broker.close(); }
  process.once('SIGTERM', stop);
  process.once('SIGINT', stop);
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main().catch(() => {
    console.error('SSH credential broker failed to start; check dependency, identity, paths, socket groups and HTTPS origin configuration.');
    process.exitCode = 1;
  });
}
