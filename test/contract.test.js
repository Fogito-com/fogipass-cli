import test from 'node:test';
import assert from 'node:assert/strict';
import { main } from '../lib/cli.js';
import { Credentials } from '../lib/credentials.js';

// Shapes mirror VaultService::project/list, VaultConnections::execute and
// VaultTotp::code. All values and identifiers are synthetic.
const id = 'a'.repeat(24), folderId = 'd'.repeat(24);
const token = `${'b'.repeat(24)}.${'c'.repeat(64)}`;
const timestamp = '2026-01-01T00:00:00Z';
const fixtures = { login: 'password', card: 'number', identity: 'address1', note: 'notes' };

for (const [type, field] of Object.entries(fixtures)) {
  for (const [scope, folder] of [['own', null], ['own', folderId], ['company', folderId], ['shared', null]]) {
    test(`complete API/CLI contract: ${scope}, ${type}, ${folder ? 'assigned folder' : 'no folder'}`, async t => {
      const saved = { access_token: token, scope, expires_at: scope === 'own' ? '2030-01-01T00:00:00Z' : null };
      const item = { id, type, name: 'Synthetic item', owner_id: 'e'.repeat(24), owner_name: 'Synthetic owner',
        folder_id: folder, revision: 'f'.repeat(32), has_totp: type === 'login', created_at: timestamp, updated_at: timestamp };
      const items = [item];
      if (scope === 'shared') {
        item.can_manage = false;
        items.push({ ...item, id: '1'.repeat(24), owner_id: '2'.repeat(24), owner_name: 'Me', folder_id: folderId, can_manage: true });
      }
      const listing = { items, count: items.length, folders: [{ id: folderId, name: 'Synthetic folder', revision: '0'.repeat(32), can_manage: true }] };
      const expected = scope === 'shared' ? [{ ...item, shared_read_only: true }, { ...items[1], shared_read_only: false }] : items;
      const status = { name: 'Synthetic connection', owner_name: 'Me', scope, expires_at: saved.expires_at };
      const totp = { code: '12345678', period: 45, server_time: 100, expires_at: 135 };
      const calls = [];
      t.mock.method(globalThis, 'fetch', async (url, options) => {
        assert.equal(options.headers.Authorization, `Bearer ${token}`);
        const path = url.replace('https://app.fogito.com/api/fogipass/cli/', '');
        const params = JSON.parse(options.body); calls.push({ path, params });
        let data;
        if (path === 'status') data = status;
        else if (path === 'items/list') {
          assert.deepEqual(params, { search: '', limit: 20, skip: 0 });
          data = { ...listing, items: items.map(value => ({ ...value, recipients: ['must-not-print'], shared_read_only: false })) };
        } else if (path === 'items/info') {
          const found = items.find(value => value.id === params.id);
          assert.ok(found);
          data = { ...found, unexpected_private_data: 'must-not-print', recipients: ['must-not-print'] };
        } else if (path === 'items/reveal') {
          assert.equal(params.id, id); assert.equal(params.revision, item.revision);
          if (params.purpose === 'totp') data = { totp: { ...totp, seed: 'must-not-print' } };
          else { assert.equal(params.purpose, 'copy'); assert.equal(params.field, field); data = { value: 'synthetic-value' }; }
        } else assert.fail('Unexpected route');
        return new Response(JSON.stringify({ status: 'success', description: '', data }), { headers: { 'Content-Type': 'application/json' } });
      });
      async function command(args, extra = {}) {
        let out = '', err = '';
        const code = await main(args, { environment: {},
          credentialsFactory: async () => new Credentials({ getPassword: async () => JSON.stringify(saved) }),
          stdout: { write: value => { out += value; } }, stderr: { write: value => { err += value; } }, ...extra });
        assert.equal(code, 0, err); assert.equal(err, ''); assert.ok(!out.includes(token));
        return out;
      }
      assert.deepEqual(JSON.parse(await command(['status'])), status);
      assert.deepEqual(JSON.parse(await command(['list'])), { ...listing, items: expected });
      for (const value of expected) assert.deepEqual(JSON.parse(await command(['get', value.id])), value);
      assert.equal(await command(['get', id, '--field', field, '--raw']), 'synthetic-value');
      if (type === 'login') assert.deepEqual(JSON.parse(await command(['totp', id])), totp);
      const before = calls.length;
      assert.equal(await command(['run', '--env', `FIRST=${id}:${field}`, '--env', `SECOND=${id}:${field}`, '--', 'synthetic-program'], {
        child: async (_, env) => { assert.equal(env.FIRST, 'synthetic-value'); assert.equal(env.SECOND, env.FIRST); return 0; },
      }), '');
      assert.deepEqual(calls.slice(before).map(call => call.path), ['items/info', 'items/reveal']);
    });
  }
}
