import { EventEmitter } from 'node:events';
import { createHash } from 'node:crypto';
import assert from 'node:assert/strict';
import test from 'node:test';
import { sshProbe } from './ssh-transport.mjs';
const key = Buffer.from('fixture-host');
const secret = 'fixture-secret';
const record = {alias:'demo', host:'demo.invalid', username:'ops', port:22, auth:'password', secret, fingerprint:'SHA256:'+createHash('sha256').update(key).digest('base64').replace(/=+$/,'')};
function fake({ hostKey = key, output = '4096 2048\n', code = 0 } = {}) {
  return class extends EventEmitter {
    connect(opts) {
      assert.equal(opts.password, secret);
      queueMicrotask(() => opts.hostVerifier(hostKey) ? this.emit('ready') : this.emit('error', Error(secret)));
    }
    exec(cmd, opts, cb) {
      assert.match(cmd, /^LC_ALL=C df -Pk \/ \| awk /);
      assert.equal(opts.pty, false);
      const stream = new EventEmitter();
      stream.stderr = new EventEmitter();
      stream.end = () => queueMicrotask(() => { stream.emit('data', Buffer.from(output)); stream.emit('close', code); });
      cb(null, stream);
    }
    destroy() { this.emit('close'); }
  };
}
test('fixed SSH transport only returns connection status or numeric disk data', async () => {
  assert.deepEqual(await sshProbe(fake(), record, 'connect'), {ok:true});
  assert.deepEqual(await sshProbe(fake(), record, 'disk'), {rootTotalKiB:4096,rootAvailableKiB:2048});
});
test('refuses unknown action and suppresses credential or remote output on failures', async () => {
  assert.throws(() => sshProbe(fake(), record, 'id'), /Unsupported operation/);
  for (const options of [{hostKey:Buffer.from('wrong')},{output:secret},{output:'x'.repeat(1025)},{code:1}]) {
    await assert.rejects(sshProbe(fake(options), record, 'disk'), {message:'SSH probe failed.'});
  }
});
