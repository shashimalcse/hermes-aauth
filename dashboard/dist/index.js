(() => {
  const sdk = window.__HERMES_PLUGIN_SDK__;
  if (!sdk || !window.__HERMES_PLUGINS__) return;
  const { createElement: h, useEffect, useState } = sdk.React;
  const api = (path, options) => sdk.fetchJSON('/api/plugins/aauth' + path, options);

  function message(error) {
    const text = error.message || '';
    try {
      const detail = JSON.parse(text.slice(text.indexOf('{'))).detail;
      if (typeof detail === 'string') return detail;
    } catch {
      // The SDK also reports network failures as plain text.
    }
    return 'Hermes could not complete the request. Try again.';
  }

  function IdentityPage() {
    const [identity, setIdentity] = useState(null);
    const [invitation, setInvitation] = useState('');
    const [pending, setPending] = useState(false);
    const [error, setError] = useState('');

    useEffect(() => {
      let active = true;
      api('/status').then(
        (result) => { if (active) setIdentity(result); },
        (failure) => { if (active) setError(message(failure)); },
      );
      return () => { active = false; };
    }, []);

    async function submit(event) {
      event.preventDefault();
      if (pending) return;
      setPending(true);
      setError('');
      try {
        const result = await api('/enroll', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ invitation }),
        });
        setIdentity(result);
        setInvitation('');
      } catch (failure) {
        const current = await api('/status').catch(() => null);
        if (current) setIdentity(current);
        setError(message(failure));
      } finally {
        setPending(false);
      }
    }

    return h('section', { className: 'space-y-4 p-6' },
      h('h1', { className: 'text-xl font-semibold' }, 'Agent identity'),
      error && h('p', { role: 'alert' }, error),
      !identity && !error && h('p', { role: 'status' }, 'Checking identity…'),
      identity?.state === 'ready' && h('div', { role: 'status' },
        h('p', null, 'Identity ready'),
        h('p', null, identity.agent),
        h('p', null, 'Durable key · ' + identity.key_store),
      ),
      identity && identity.state !== 'ready' && h('form', { onSubmit: submit, className: 'space-y-3' },
        identity.state === 'new'
          ? h('label', { className: 'block' },
              'Invitation link',
              h('input', {
                className: 'block w-full max-w-lg rounded-md border bg-transparent px-3 py-2',
                type: 'password', autoComplete: 'off', spellCheck: false, maxLength: 4096,
                value: invitation, required: true, disabled: pending,
                onChange: (event) => setInvitation(event.target.value),
              }),
            )
          : h('p', null, 'Your identity is enrolled. Finish setup to give Hermes access.'),
        h('button', {
          className: 'rounded-md border px-3 py-2', type: 'submit', disabled: pending,
        }, pending ? 'Setting up…' : identity.state === 'resume' ? 'Finish setup' : 'Set up identity'),
      ),
    );
  }

  window.__HERMES_PLUGINS__.register('aauth', IdentityPage);
})();
