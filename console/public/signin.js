'use strict';
// Console sign-in. The first time, it asks you to choose the password. © Masked Group 2026. All rights reserved.
(async () => {
  const $ = (id) => document.getElementById(id);
  const state = await (await fetch('/auth/state')).json();
  const setup = state.needsSetup;
  $('line').textContent = setup
    ? 'Choose a password for this console. You will need it every time you open it. It is stored only as a scrambled hash on this computer.'
    : 'Enter the console password.';
  if (setup) { $('again-row').hidden = false; $('pw2').required = true; $('pw').autocomplete = 'new-password'; $('pw').minLength = 10; $('go').textContent = 'Create password and open'; }
  $('form').hidden = false; $('pw').focus();
  $('form').addEventListener('submit', async (e) => {
    e.preventDefault(); $('err').hidden = true;
    if (setup && $('pw').value !== $('pw2').value) { $('err').textContent = 'The two passwords are different.'; $('err').hidden = false; return; }
    $('go').disabled = true;
    try {
      const r = await fetch(setup ? '/auth/setup' : '/auth/signin', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ password: $('pw').value }) });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(j.error || 'That did not work.');
      location.replace('/');
    } catch (x) { $('err').textContent = x.message; $('err').hidden = false; $('pw').select(); } finally { $('go').disabled = false; }
  });
})();
