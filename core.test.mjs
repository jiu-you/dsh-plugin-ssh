import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { connectionOptions, normalize, pingAlias, publicRecord } from './core.mjs';

const hostKey = Buffer.from('fixture host key');
const fingerprint = 'SHA256:' + createHash('sha256').update(hostKey).digest('base64').replace(/=+$/, '');
const secret = 'synthetic test credential';
const record = normalize({ alias: 'fixture', host: 'example.test', port: 22, username: 'ops', fingerprint, auth: 'password', secret });

test('validation rejects out-of-range ports and key fingerprint mismatch', () => {
  for (const port of [0, 65536, '22']) assert.throws(() => normalize({ ...record, port }));
  const opts = connectionOptions(record);
  assert.equal(opts.hostVerifier(hostKey), true);
  assert.equal(opts.hostVerifier(Buffer.from('another key')), false);
});

test('credentials stay out of report and error responses', async () => {
  const records = new Map([[record.alias, record]]);
  assert.equal(publicRecord(record).credentialConfigured, true);
  assert.equal(Object.hasOwn(publicRecord(record), 'secret'), false);
  assert.deepEqual(await pingAlias(records, record.alias, async opts => assert.equal(opts.password, secret)), { alias: record.alias, ok: true });
  const result = await pingAlias(records, record.alias, async () => { throw Error(secret); });
  assert.equal(result.ok, false);
  assert.ok(!JSON.stringify(result).includes(secret));
});

test('unknown alias never opens a connection', async () => {
  let called = false;
  const result = await pingAlias(new Map(), 'missing', async () => { called = true; });
  assert.equal(result.ok, false);
  assert.equal(called, false);
});
