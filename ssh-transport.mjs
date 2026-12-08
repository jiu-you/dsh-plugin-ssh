// Credential-service transport: authenticate, optionally run one fixed probe.
import { connectionOptions } from './core.mjs';

const DISK = "LC_ALL=C df -Pk / | awk 'NR==2 {print $2, $4}'";
const OUTPUT_LIMIT = 1024;

export function sshProbe(Client, record, action) {
  if (action !== 'connect' && action !== 'disk') throw Error('Unsupported operation.');
  const opts = connectionOptions(record);
  return new Promise((resolve, reject) => {
    const client = new Client();
    let settled = false;
    const finish = (ok, result) => {
      if (settled) return;
      settled = true;
      clearTimeout(deadline);
      try { client.destroy(); } catch { /* Nothing to expose to the caller. */ }
      if (ok) resolve(result);
      else reject(Error('SSH probe failed.'));
    };
    const failed = () => finish(false);
    const deadline = setTimeout(failed, 12000);
    client.on('error', failed);
    client.once('close', failed);
    client.once('ready', () => {
      if (settled) return;
      if (action === 'connect') return finish(true, { ok: true });
      try {
        client.exec(DISK, { pty: false }, (err, stream) => {
          if (err) return failed();
          if (settled) return stream.destroy();
          const chunks = [];
          let size = 0;
          stream.on('error', failed);
          stream.stderr.on('data', failed);
          stream.on('data', data => {
            if (settled) return;
            size += data.length;
            if (size > OUTPUT_LIMIT) return failed();
            chunks.push(data);
          });
          stream.once('close', code => {
            const match = /^([0-9]{1,16})[ \t]+([0-9]{1,16})\r?\n?$/.exec(Buffer.concat(chunks).toString('utf8'));
            if (code !== 0 || !match) return failed();
            const [, total, available] = match.map(Number);
            if (!Number.isSafeInteger(total) || !Number.isSafeInteger(available) || total < available) return failed();
            finish(true, { rootTotalKiB: total, rootAvailableKiB: available });
          });
          stream.end();
        });
      } catch { failed(); }
    });
    try { client.connect(opts); } catch { failed(); }
  });
}
