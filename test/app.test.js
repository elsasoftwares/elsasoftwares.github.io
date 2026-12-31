const test = require('node:test'), assert = require('node:assert');
const { spawn } = require('child_process'), fs = require('fs'), os = require('os'), path = require('path');
const base = 'http://localhost:3999';

function client() {
  let cookie = '';
  return async function call(url, method = 'GET', body, csrf = true) {
    const headers = { cookie };
    if (method !== 'GET' && csrf) headers['x-csrf-token'] = (await (await call('/api/csrf')).json()).token, headers.cookie = cookie;
    if (body && !(body instanceof FormData)) headers['content-type'] = 'application/json', body = JSON.stringify(body);
    const res = await fetch(base + url, { method, headers, body });
    const set = res.headers.getSetCookie()[0]; if (set) cookie = set.split(';')[0];
    return res;
  };
}

test('security and release flow', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'elsa-'));
  const server = spawn(process.execPath, ['server.js'], { cwd: path.join(__dirname, '..'), env: { ...process.env, PORT: '3999', DATA_DIR: dir, ADMIN_PASSWORD: 'test-password-123', CLAMSCAN_PATH: '/no/clamscan' }, stdio: 'inherit' });
  t.after(() => server.kill());
  for (let i = 0; i < 50; i++) { try { await fetch(base + '/api/health'); break; } catch { await new Promise(r => setTimeout(r, 200)); } }
  const admin = client();
  assert.equal((await admin('/api/auth/login', 'POST', { email: 1 })).status, 400);
  assert.equal((await admin('/api/auth/logout', 'POST', {}, false)).status, 403);
  assert.equal((await admin('/api/auth/login', 'POST', { email: 'admin@elsasoftware.local', password: 'test-password-123' })).status, 200);

  const form = fields => { const f = new FormData(); for (const [k, v] of Object.entries(fields)) f.append(k, v); f.append('file', new Blob([fields.version]), 'a.zip'); return f; };
  const { id } = await (await admin('/api/developer/apps', 'POST', form({ name: 'Demo', category: 'Tools', platform: 'Windows', description: 'Demo app', version: '1' }))).json();
  const publish = () => admin(`/api/admin/apps/${id}`, 'PATCH', { status: 'published' });
  assert.equal((await publish()).status, 423);
  await admin(`/api/admin/apps/${id}/manual-review`, 'POST', { note: 'Checked in a sandbox' });
  assert.equal((await publish()).status, 200);

  for (const version of ['2', '3']) await admin(`/api/developer/apps/${id}/versions`, 'POST', form({ version }));
  assert.equal(await (await admin(`/api/apps/${id}/download`)).text(), '1');
  const [older, newer] = (await (await admin('/api/admin/versions')).json()).versions;
  await admin(`/api/admin/versions/${newer.id}/manual-review`, 'POST', { note: 'Checked in a sandbox' });
  assert.equal((await admin(`/api/admin/versions/${newer.id}`, 'PATCH', { status: 'published' })).status, 200);
  assert.equal(await (await admin(`/api/apps/${id}/download`)).text(), '3');
  assert.equal((await admin(`/api/admin/versions/${older.id}`, 'PATCH', { status: 'published' })).status, 404);
});
