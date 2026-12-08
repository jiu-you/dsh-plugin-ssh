import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { once } from 'node:events';
import test from 'node:test';
import ssh2 from 'ssh2';
import { sshProbe } from './ssh-transport.mjs';

const { Server, Client, utils } = ssh2;
const generate = () => generateKeyPairSync('rsa', { modulusLength: 2048, privateKeyEncoding: {format:'pem',type:'pkcs1'}, publicKeyEncoding: {format:'pem',type:'pkcs1'} }).privateKey;

test('loopback SSH negotiates both auth types, pins the server key, and runs only the fixed probe', async (t) => {
  const hostKey = generate();
  const userKey = generate();
  const publicKey = utils.parseKey(userKey).getPublicSSH();
  const password = 'synthetic fixture only';
  const fingerprints = raw => 'SHA256:' + createHash('sha256').update(raw).digest('base64').replace(/=+$/, '');
  let operations = 0;
  const connections = new Set();
  const server = new Server({ hostKeys: [hostKey] }, connection => {
    connections.add(connection);
    connection.on('error', () => {});
    connection.once('close', () => connections.delete(connection));
    connection.on('authentication', ctx => {
      if (ctx.username !== 'test') return ctx.reject(['password','publickey']);
      if (ctx.method === 'password' && ctx.password === password) return ctx.accept();
      if (ctx.method === 'publickey' && ctx.key.data.equals(publicKey)) {
        if (!ctx.signature || utils.parseKey(userKey).verify(ctx.blob, ctx.signature, ctx.hashAlgo) === true) return ctx.accept();
      }
      ctx.reject(['password','publickey']);
    });
    connection.on('ready', () => connection.on('session', accept => {
      accept().on('exec', (acceptExec, reject, info) => {
        if (info.command !== "LC_ALL=C df -Pk / | awk 'NR==2 {print $2, $4}'") return reject();
        operations++;
        const stream = acceptExec(); stream.write('4096 2048\n'); stream.exit(0); stream.end();
      });
    }));
  });
  server.listen(0,'127.0.0.1');
  await once(server, 'listening');
  t.after(() => { for (const c of connections) c.end(); server.close(); });
  const fields = {alias:'fixture', host:'127.0.0.1', port:server.address().port, username:'test', fingerprint:fingerprints(utils.parseKey(hostKey).getPublicSSH())};
  assert.deepEqual(await sshProbe(Client, {...fields,auth:'password',secret:password},'connect'), {ok:true});
  assert.deepEqual(await sshProbe(Client, {...fields,auth:'privateKey',secret:userKey},'disk'), {rootTotalKiB:4096,rootAvailableKiB:2048});
  await assert.rejects(sshProbe(Client, {...fields, fingerprint:fingerprints(Buffer.from('wrong host key')),auth:'password',secret:password},'disk'), {message:'SSH probe failed.'});
  assert.equal(operations,1);
});
