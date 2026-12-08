import { request } from 'node:http';

export const name = 'jiu-ssh';
export const inject = ['tools'];
export const PROBE_SOCKET = '/run/dsh-jiu-ssh/probe.sock';
const ALIAS = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const validAlias = alias => typeof alias === 'string' && ALIAS.test(alias);
const TIMEOUT_MS = 15000;
const MAX_RESPONSE_BYTES = 128 * 1024;

function probe(socketPath, method, path, body, signal) {
  return new Promise((resolve, reject) => {
    const unavailable = () => reject(new Error('SSH probe unavailable.'));
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const req = request({
      socketPath, method, path, signal, agent: false,
      headers: payload === undefined ? {} : {
        'content-type': 'application/json', 'content-length': Buffer.byteLength(payload),
      },
    }, res => {
      res.on('error', unavailable);
      if (res.statusCode !== 200) {
        res.destroy();
        reject(new Error(res.statusCode === 404 && path === '/disk'
          ? 'Unknown SSH alias.' : 'SSH probe failed.'));
        return;
      }
      let size = 0;
      const chunks = [];
      res.on('data', chunk => {
        size += chunk.length;
        if (size > MAX_RESPONSE_BYTES) req.destroy(new Error('Response limit exceeded.'));
        else chunks.push(chunk);
      });
      res.on('end', () => {
        try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
        catch { unavailable(); }
      });
    });
    const deadline = setTimeout(() => req.destroy(new Error('Probe deadline exceeded.')), TIMEOUT_MS);
    req.once('close', () => clearTimeout(deadline));
    req.on('error', unavailable);
    req.end(payload);
  });
}

const strictObject = (properties, required = Object.keys(properties)) => ({
  type: 'object', properties, required, additionalProperties: false,
});
const record = args => args !== null && typeof args === 'object' && !Array.isArray(args);
const jsonText = (_args, value) => [{ type: 'text', text: JSON.stringify(value) }];
const aliasSchema = { type: 'string', description: 'A saved SSH alias returned by jiu_ssh_list_aliases.' };
// rc.5's canonical JSON Schema subset does not support numeric bounds.
const kib = { type: 'integer' };

export function createProbeTools(socketPath = PROBE_SOCKET) {
  return [
    {
      name: 'jiu_ssh_list_aliases',
      description: 'List the configured SSH server aliases available for read-only disk probes.',
      parameters: strictObject({}),
      output: {
        schema: strictObject({ aliases: { type: 'array', items: { type: 'string' } } }),
        render: jsonText,
      },
      async execute(args, { signal }) {
        if (!record(args) || Object.keys(args).length) throw new Error('This tool accepts no arguments.');
        const data = await probe(socketPath, 'GET', '/aliases', undefined, signal);
        if (!Array.isArray(data?.aliases) || !data.aliases.every(validAlias)) {
          throw new Error('Invalid SSH alias list.');
        }
        return { aliases: data.aliases };
      },
    },
    {
      name: 'jiu_ssh_disk',
      description: 'Read total and available capacity in KiB on the root filesystem of a saved SSH alias. No custom command or filesystem path is accepted.',
      parameters: strictObject({ alias: aliasSchema }),
      output: {
        schema: strictObject({ alias: { type: 'string' }, rootTotalKiB: kib, rootAvailableKiB: kib }),
        render: jsonText,
      },
      async execute(args, { signal }) {
        if (!record(args) || Object.keys(args).length !== 1 || !Object.hasOwn(args, 'alias') || !validAlias(args.alias)) {
          throw new Error('Provide only a valid SSH alias.');
        }
        const { alias } = args;
        const data = await probe(socketPath, 'POST', '/disk', { alias }, signal);
        const { rootTotalKiB, rootAvailableKiB } = data ?? {};
        if (!Number.isSafeInteger(rootTotalKiB) || !Number.isSafeInteger(rootAvailableKiB)
            || rootAvailableKiB < 0 || rootTotalKiB < rootAvailableKiB) {
          throw new Error('Invalid SSH disk response.');
        }
        return { alias, rootTotalKiB, rootAvailableKiB };
      },
    },
  ];
}

export function apply(ctx) {
  for (const tool of createProbeTools()) ctx.tools.register(tool);
}
