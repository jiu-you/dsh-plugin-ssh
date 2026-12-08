// DSH 0.2.2-rc.5 loads Web client exports as registered factories, not ESM.
window.__ModuleLoader__.load({
  id: 'dsh-plugin-jiu-ssh',
  factory: require => {
    const { createElement: h, useEffect, useRef, useState } = require('react');
    const title = 'SSH Servers';
    const aliasPattern = '[A-Za-z0-9][A-Za-z0-9_\\-]{0,63}';
    const validAlias = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
    const portPattern = { type: 'number', min: 1, max: 65535, step: 1 };
    const stack = { display: 'grid', gap: '0.65rem' };
    const row = { display: 'flex', gap: '0.6rem', flexWrap: 'wrap' };
    const control = { font: 'inherit', color: 'inherit', background: 'transparent', padding: '0.35rem', width: '100%', boxSizing: 'border-box' };

    async function request(path, signal, method = 'GET', body) {
      const response = await fetch(`/jiu-ssh-admin${path}`, {
        method, signal: AbortSignal.any([signal, AbortSignal.timeout(18000)]),
        mode: 'same-origin', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
        ...(body === undefined ? {} : { headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
      });
      if (!response.ok) {
        await response.body?.cancel();
        if (response.status === 401 || response.status === 403) throw new PublicError('SSH management access was denied.');
        if (response.status === 404) throw new PublicError('The SSH management endpoint or saved alias was not found.');
        if (response.status === 400 || response.status === 413 || response.status === 422) throw new PublicError('The broker rejected the SSH settings. Check the fields and credential size.');
        if (path === '/test' && response.status === 502) throw new PublicError('The SSH connection could not be verified.');
        throw new PublicError('The SSH management request failed.');
      }
      return response;
    }

    function publicServers(data) {
      if (!Array.isArray(data?.servers)) throw new Error('Invalid saved-server list.');
      return data.servers.map(({ alias, host, port, username, fingerprint, auth }) => {
        if (typeof alias !== 'string' || !validAlias.test(alias) || typeof host !== 'string' ||
            !Number.isInteger(port) || typeof username !== 'string' || typeof fingerprint !== 'string' ||
            !['password', 'privateKey'].includes(auth)) throw new Error('Invalid saved-server list.');
        return { alias, host, port, username, fingerprint, auth };
      });
    }

    function SSHSettings() {
      const [servers, setServers] = useState(null);
      const [editing, setEditing] = useState(null);
      const [auth, setAuth] = useState('password');
      const [formVersion, setFormVersion] = useState(0);
      const [busy, setBusy] = useState(false);
      const [notice, setNotice] = useState({ text: '', error: false });
      const pending = useRef(null);

      function clearSecret(control) {
        if (control) control.value = '';
      }
      function edit(server) {
        setEditing(server);
        setAuth(server?.auth ?? 'password');
        setFormVersion(value => value + 1);
      }
      async function load(signal) {
        const list = publicServers(await (await request('/servers', signal)).json());
        if (!signal.aborted) setServers(list);
      }
      async function run(action) {
        if (pending.current !== null) return;
        const operation = new AbortController();
        pending.current = operation;
        setBusy(true);
        setNotice({ text: '', error: false });
        try {
          const text = await action(operation.signal);
          if (!operation.signal.aborted && text) setNotice({ text, error: false });
        } catch (error) {
          if (!operation.signal.aborted) {
            // Fetch/JSON errors may embed untrusted response text. Show only tagged local messages.
            setNotice({ text: friendlyError(error), error: true });
          }
        } finally {
          if (pending.current === operation) {
            pending.current = null;
            setBusy(false);
          }
        }
      }
      useEffect(() => {
        void run(load);
        return () => { pending.current?.abort(); pending.current = null; };
      }, []);

      async function refreshAfterChange(signal, success) {
        try { await load(signal); }
        catch { throw new PublicError(`${success} Could not refresh the list; use Refresh.`); }
        return success;
      }
      function submit(event) {
        event.preventDefault();
        if (pending.current !== null) return;
        const form = event.currentTarget;
        const data = new FormData(form);
        const secret = data.get('secret');
        clearSecret(form.elements.namedItem('secret'));
        const payload = {
          alias: editing?.alias ?? data.get('alias'), host: data.get('host'), port: Number(data.get('port')),
          username: data.get('username'), fingerprint: data.get('fingerprint'), auth,
          ...(secret === '' ? {} : { secret }),
        };
        if (secret === '' && (!editing || Object.keys(payload).some(key => payload[key] !== editing[key]))) {
          setNotice({ text: 'Enter the SSH credential when adding a server or changing its settings.', error: true });
          return;
        }
        void run(async signal => {
          const response = await request('/servers', signal, 'POST', payload);
          await response.body?.cancel();
          if (!signal.aborted) edit(null);
          return refreshAfterChange(signal, 'SSH server saved.');
        });
      }
      function testServer(alias) {
        void run(async signal => {
          const response = await request('/test', signal, 'POST', { alias });
          if ((await response.json())?.ok !== true) throw new PublicError(`SSH connection not verified for ${alias}.`);
          return `SSH connection verified for ${alias}.`;
        });
      }
      function deleteServer(alias) {
        if (!window.confirm(`Delete the saved SSH server "${alias}"?`)) return;
        void run(async signal => {
          const response = await request(`/servers/${encodeURIComponent(alias)}`, signal, 'DELETE');
          await response.body?.cancel();
          if (!signal.aborted && editing?.alias === alias) edit(null);
          return refreshAfterChange(signal, 'SSH server deleted.');
        });
      }

      const keepSecret = editing !== null && editing.auth === auth;
      const secretAttrs = {
        name: 'secret', style: control, required: !keepSecret, autoComplete: 'new-password', maxLength: 16384,
        autoCapitalize: 'none', spellCheck: false,
      };
      const field = (label, attrs) => h('label', { style: stack }, label, h('input', { style: control, required: true, ...attrs }));
      const button = (text, onClick, props) => h('button', { type: 'button', disabled: busy, onClick, ...props }, text);
      return h('section', { 'aria-label': title, style: { ...stack, padding: '1rem' } },
        h('h2', null, title),
        h('p', null, 'Save approved SSH targets with a verified host key. Credentials are write-only. DSH tools can list aliases and check root disk capacity.'),
        h('div', { role: notice.error ? 'alert' : 'status' }, notice.text || (busy ? 'Working…' : '')),
        h('div', { style: row }, h('h3', null, 'Saved servers'), button('Refresh', () => void run(load))),
        servers === null ? null : servers.length === 0 ? h('p', null, 'No SSH servers saved.') :
          h('ul', { style: stack }, ...servers.map(server => h('li', { key: server.alias },
            h('strong', null, server.alias),
            h('div', { style: { overflowWrap: 'anywhere' } }, `${server.username} @ ${server.host} · port ${server.port}`),
            h('div', { style: { overflowWrap: 'anywhere' } }, server.fingerprint),
            h('div', { style: row },
              button('Edit', () => edit(server), { 'aria-label': `Edit ${server.alias}` }),
              button('Test', () => testServer(server.alias), { 'aria-label': `Test ${server.alias}` }),
              button('Delete', () => deleteServer(server.alias), { 'aria-label': `Delete ${server.alias}` })),
          ))),
        h('form', { key: formVersion, onSubmit: submit, autoComplete: 'off', method: 'post' },
          h('fieldset', { disabled: busy, style: stack },
            h('legend', null, editing ? `Edit ${editing.alias}` : 'Add a server'),
            field('Alias', { name: 'alias', pattern: aliasPattern, maxLength: 64, defaultValue: editing?.alias ?? '', readOnly: editing !== null, autoCapitalize: 'none' }),
            field('Host', { name: 'host', pattern: '[A-Za-z0-9][A-Za-z0-9.:\\-]{0,252}', maxLength: 253, defaultValue: editing?.host ?? '', autoCapitalize: 'none' }),
            field('Port', { name: 'port', ...portPattern, defaultValue: editing?.port ?? 22 }),
            field('Username', { name: 'username', pattern: '[A-Za-z0-9_][A-Za-z0-9_.\\-]{0,63}', maxLength: 64, defaultValue: editing?.username ?? '', autoCapitalize: 'none' }),
            field('Host key fingerprint', { name: 'fingerprint', pattern: 'SHA256:[A-Za-z0-9+\\/]{43}', placeholder: 'SHA256:…', defaultValue: editing?.fingerprint ?? '', autoCapitalize: 'none', spellCheck: false }),
            h('small', null, 'Verify the OpenSSH SHA256 fingerprint from a trusted source before saving.'),
            h('label', { style: stack }, 'Authentication', h('select', {
              name: 'auth', value: auth, style: control,
              onChange: event => {
                clearSecret(event.currentTarget.form.elements.namedItem('secret'));
                setAuth(event.currentTarget.value);
              },
            }, h('option', { value: 'password' }, 'Password'), h('option', { value: 'privateKey' }, 'Private key'))),
            h('label', { style: stack }, auth === 'password' ? 'Password' : 'Private key',
              auth === 'password' ? h('input', { ...secretAttrs, type: 'password' }) : h('textarea', { ...secretAttrs, rows: 5 })),
            keepSecret && h('small', null, 'Leave the credential blank only if the settings are unchanged.'),
            h('div', { style: row }, h('button', { type: 'submit' }, 'Save'), editing && button('Cancel edit', () => edit(null))),
          ),
        ),
      );
    }

    class PublicError extends Error {}
    const friendlyError = error => error instanceof PublicError ? error.message : 'Could not complete SSH management. Check access or try again.';

    return {
      name: 'jiu-ssh-settings',
      inject: ['slots'],
      apply(ctx) {
        ctx.slots.inject('settings.section', () => ctx.slots.register({
          name: 'settings.section', id: 'jiu-ssh', order: 85, label: () => title,
        }, SSHSettings));
      },
    };
  },
});