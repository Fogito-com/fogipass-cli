import test from 'node:test';
import assert from 'node:assert/strict';
import { main, parse, output } from '../lib/cli.js';
import { CliError } from '../lib/errors.js';
import { binding, browserCommand, runChild } from '../lib/process.js';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { spawn, spawnSync } from 'node:child_process';

const id = 'a'.repeat(24), token = `${id}.${'b'.repeat(64)}`;
const saved = { access_token: token, scope: 'own', expires_at: '2030-01-01T00:00:00Z' };
const device = { device_code: 'b'.repeat(64), user_code: 'ABCD-EF01-2345', verification_uri: 'https://app.fogito.com/fogipass/settings/connections/authorize', expires_in: 600, interval: 5 };
const authorized = { ...saved, state: 'authorized', connection_id: id, token_type: 'Bearer' };

function fixture(replies = []) {
  const state = { out: '', err: '', saved: null, calls: [], slept: [], opened: [], deleted: 0, probed: 0, time: 0 };
  state.context = {
    stdout: { write: text => { state.out += text; } }, stderr: { write: text => { state.err += text; } },
    credentialsFactory: async () => state.credentials,
    clientFactory: (environment, credential) => ({ origin: environment === 'dev' ? 'https://dev.fogito.com' : 'https://app.fogito.com',
      request: async (path, values) => {
        state.calls.push({ environment, credential, path, values });
        const result = replies.shift(); if (result instanceof Error) throw result;
        assert.notEqual(result, undefined, `Missing fixture for ${path}`); return result;
      },
      field: async (...args) => { state.calls.push({ field: args }); return 'synthetic-secret'; },
    }),
    sleep: async ms => { state.time += ms; state.slept.push(ms); }, now: () => state.time,
    browser: async uri => { state.opened.push(uri); return true; }, environment: {},
  };
  state.credentials = { load: async () => state.saved, save: async value => { state.saved = value; },
    delete: async () => { state.saved = null; state.deleted++; }, probe: async () => { state.probed++; } };
  return state;
}

test('browser login stores credential without printing it, using server approval and pacing', async () => {
  const state = fixture([device, { state: 'pending' }, authorized]);
  assert.equal(await main(['login', '--name', 'Fixture'], state.context), 0);
  assert.equal(state.saved.access_token, token); assert.equal(state.probed, 1);
  assert.deepEqual(state.opened, [device.verification_uri]); assert.deepEqual(state.slept, [5000, 5000]);
  assert.ok(state.err.includes(device.user_code)); assert.ok(!(state.out + state.err).includes(token));
  assert.ok(!state.err.includes(device.device_code)); assert.equal(JSON.parse(state.out).scope, 'own');
  assert.deepEqual(state.calls.map(call => call.path), ['device/start', 'device/poll', 'device/poll']);
  assert.deepEqual(state.calls[0].values, { name: 'Fixture', supports_shared: true, supports_persistent: true });
  assert.deepEqual(state.calls[1].values, { device_code: device.device_code });
});

test('only browser approval selects the scope; status must agree with the stored approval', async () => {
  assert.throws(() => parse(['login', '--scope', 'shared']));
  for (const scope of ['shared', 'company']) {
    const state = fixture([device, { ...authorized, scope }]);
    assert.equal(await main(['login', '--no-browser'], state.context), 0);
    assert.equal(state.saved.scope, scope);
    assert.deepEqual(JSON.parse(state.out), { connected: true, environment: 'production', scope, expires_at: saved.expires_at });
  }
  for (const scope of ['admin', 'company', 'own', null]) {
    const state = fixture([{ name: 'Fixture', owner_name: 'Synthetic owner', scope, expires_at: saved.expires_at }]);
    state.saved = { ...saved, scope: 'shared' };
    assert.equal(await main(['status'], state.context), 1);
    assert.equal(JSON.parse(state.err).error, 'invalid_response');
    assert.equal(state.out, '');
  }
});

test('login and status preserve explicit null or a legacy expiry without adding fields', async () => {
  for (const expires_at of [null, '2030-03-01T00:00:00+01:00']) {
    const login = fixture([device, { ...authorized, expires_at }]);
    assert.equal(await main(['login'], login.context), 0);
    assert.match(login.err, /until revoked/);
    assert.equal(login.saved.expires_at, expires_at);
    assert.deepEqual(JSON.parse(login.out), { connected: true, environment: 'production', scope: 'own', expires_at });
    const data = { name: 'Fixture', owner_name: 'Synthetic owner', scope: 'own', expires_at };
    const status = fixture([data]); status.saved = login.saved;
    assert.equal(await main(['status'], status.context), 0);
    assert.deepEqual(JSON.parse(status.out), data);
  }
});

test('missing or malformed expiry is not a persistent approval', async () => {
  for (const expires_at of [undefined, '', false, 0, '0', 'null', '2030-02-30T12:00:00Z', [], {}]) {
    const reply = { ...authorized, expires_at };
    if (expires_at === undefined) delete reply.expires_at;
    const login = fixture([device, reply, { ok: true }]);
    assert.equal(await main(['login'], login.context), 1);
    assert.equal(login.calls.at(-1).path, 'logout');
    assert.equal(login.saved, null); assert.equal(login.out, '');
    const status = fixture([{ ...reply, name: 'Fixture', owner_name: 'Synthetic owner' }]); status.saved = saved;
    assert.equal(await main(['status'], status.context), 1);
    assert.equal(JSON.parse(status.err).error, 'invalid_response'); assert.equal(status.out, '');
  }
});

test('status rejects a changed approval lifetime, not equivalent timestamps', async () => {
  for (const [expires_at, expected] of [[null, 1], ['2031-01-01T00:00:00Z', 1], ['2030-01-01T01:00:00+01:00', 0]]) {
    const state = fixture([{ name: 'Test', owner_name: 'Me', scope: 'own', expires_at }]);
    state.saved = saved;
    assert.equal(await main(['status'], state.context), expected);
  }
});

test('no-browser, rate limiting, denied approval and timeout', async () => {
  const state = fixture([device, new CliError('rate_limited', 'Wait', 429), authorized]);
  assert.equal(await main(['login', '--no-browser'], state.context), 0); assert.equal(state.opened.length, 0);
  assert.deepEqual(state.slept, [5000, 10000, 5000]);
  const denied = fixture([device, { state: 'denied' }]);
  assert.equal(await main(['login'], denied.context), 1); assert.equal(denied.saved, null);
  const expired = fixture([{ ...device, expires_in: 1 }]);
  assert.equal(await main(['login'], expired.context), 1); assert.equal(expired.calls.length, 1);
});

test('malformed authorization data never opens untrusted URL or stores invalid tokens', async () => {
  for (const change of [{ verification_uri: 'https://evil.invalid' }, { user_code: '\x1b[2J' }, { device_code: 'bad' }, { interval: 0 }, { expires_in: null }, { expires_in: 999999 }]) {
    const state = fixture([{ ...device, ...change }]);
    assert.equal(await main(['login'], state.context), 1); assert.equal(state.opened.length, 0); assert.equal(state.saved, null);
  }
  for (const change of [{ access_token: 'bad' }, { scope: 'admin' }, { connection_id: 'c'.repeat(24) }, { expires_at: 'bad' }]) {
    const state = fixture([device, { ...authorized, ...change }]);
    assert.equal(await main(['login'], state.context), 1); assert.equal(state.saved, null);
  }
});

test('keychain write failure revokes newly approved connection', async () => {
  const state = fixture([device, authorized, { ok: true }]);
  state.credentials.save = async () => { throw new CliError('keychain_unavailable', 'Locked'); };
  assert.equal(await main(['login'], state.context), 1);
  assert.equal(state.calls.at(-1).path, 'logout'); assert.equal(state.calls.at(-1).credential, token);
  assert.ok(!(state.out + state.err).includes(token));
});

test('failed cleanup warns to revoke in settings, without leaking a token', async () => {
  const state = fixture([device, authorized, new CliError('unavailable', 'Offline', 503)]);
  state.credentials.save = async () => { throw new CliError('keychain_unavailable', 'Locked'); };
  assert.equal(await main(['login'], state.context), 1); assert.match(state.err, /Revoke this connection/); assert.ok(!state.err.includes(token));
});

test('existing login is not overwritten and failed probe never starts authorization', async () => {
  const existing = fixture(); existing.saved = saved;
  assert.equal(await main(['login'], existing.context), 1); assert.equal(existing.calls.length, 0);
  const broken = fixture(); broken.credentials.probe = async () => { throw new CliError('keychain_unavailable', 'Locked'); };
  assert.equal(await main(['login'], broken.context), 1); assert.equal(broken.calls.length, 0);
});

test('logout removes keychain only after success or already-revoked response', async () => {
  for (const response of [{ ok: true }, new CliError('connection_expired', 'Revoked', 401), new CliError('unavailable', 'Offline', 503)]) {
    const state = fixture([response]); state.saved = saved;
    const unavailable = response.status === 503;
    assert.equal(await main(['logout'], state.context), unavailable ? 1 : 0);
    assert.equal(state.deleted, unavailable ? 0 : 1);
  }
});

test('logout must confirm revocation and must not remove a replacement connection', async () => {
  for (const reply of [{}, { ok: false }, { ok: 'true' }]) {
    const state = fixture([reply]); state.saved = saved;
    assert.equal(await main(['logout'], state.context), 1);
    assert.equal(state.saved, saved); assert.equal(state.out, '');
  }
  const state = fixture([{ ok: true }]); let loads = 0;
  state.credentials.load = async () => ++loads === 1 ? saved : { ...saved, access_token: token.replaceAll('b', 'c') };
  assert.equal(await main(['logout'], state.context), 1);
  assert.equal(state.deleted, 0); assert.equal(state.out, '');
});

test('stale sessions stop reads and logout without discarding the pairing; only confirmed expiry is terminal', async t => {
  let error_code = 'authentication_required';
  const calls = [];
  t.mock.method(globalThis, 'fetch', async url => {
    calls.push(url);
    if (url.endsWith('items/info')) return Response.json({ status: 'success', data: { id, revision: 'current' } });
    return Response.json({ status: 'error', error_code, description: 'must-not-print' }, { status: 401 });
  });
  const state = fixture();
  delete state.context.clientFactory;
  const pairing = { ...saved, expires_at: null };
  state.saved = pairing;
  let started = false;
  state.context.child = async () => { started = true; return 0; };
  for (const args of [['status'], ['run', '--env', `X=${id}:password`, '--', 'example'], ['logout']]) {
    state.err = '';
    assert.equal(await main(args, state.context), 1);
    const error = JSON.parse(state.err);
    assert.equal(error.error, 'authentication_required');
    assert.match(error.message, /same owner.*same company.*Settings > Authorized connections > Refresh session/);
    assert.doesNotMatch(state.err, /must-not-print|fogipass logout/);
    assert.equal(state.saved, pairing); assert.equal(state.out, ''); assert.equal(state.deleted, 0);
  }
  assert.equal(started, false);
  assert.deepEqual(calls.map(url => url.split('/').at(-1)), ['status', 'info', 'reveal', 'logout']);
  error_code = undefined;
  assert.equal(await main(['logout'], state.context), 1);
  assert.equal(state.saved, pairing);
  error_code = 'connection_expired';
  state.err = '';
  assert.equal(await main(['status'], state.context), 1);
  assert.equal(JSON.parse(state.err).error, 'connection_expired');
  assert.match(state.err, /fogipass logout/);
  assert.equal(await main(['logout'], state.context), 0);
  assert.equal(state.deleted, 1);
});

test('a contradictory HTTP 401 cannot discard a connection', async t => {
  const state = fixture(); state.saved = saved;
  delete state.context.clientFactory;
  t.mock.method(globalThis, 'fetch', async () => Response.json({ status: 'success', error_code: 'connection_expired' }, { status: 401 }));
  assert.equal(await main(['logout'], state.context), 1);
  assert.equal(state.saved, saved); assert.equal(state.out, '');
});

test('additional interpreter and logging options are not secret destinations', () => {
  for (const name of ['RUBYOPT', 'PERL5OPT', 'JDK_JAVA_OPTIONS', 'JAVA_TOOL_OPTIONS', '_JAVA_OPTIONS', 'SSLKEYLOGFILE']) {
    assert.throws(() => binding(name + '=' + id + ':password'), { code: 'invalid_arguments' });
  }
});

test('status is projected and missing/revoked connection fails closed', async () => {
  const state = fixture([{ name: 'Fixture', owner_name: 'Synthetic owner', scope: 'own', expires_at: saved.expires_at, access_token: token }]); state.saved = saved;
  assert.equal(await main(['status'], state.context), 0); assert.ok(!state.out.includes(token));
  const missing = fixture(); assert.equal(await main(['status'], missing.context), 1); assert.equal(missing.calls.length, 0);
  const revoked = fixture([new CliError('connection_expired', 'Revoked', 401)]); revoked.saved = saved;
  assert.equal(await main(['status'], revoked.context), 1); assert.equal(revoked.out, '');
});

test('list/search uses only metadata endpoint and pagination', async () => {
  const state = fixture([{ items: [], folders: [], count: 0 }]); state.saved = saved;
  assert.equal(await main(['list', '--search', 'Fixture', '--limit', '50', '--skip', '10'], state.context), 0);
  assert.deepEqual(state.calls[0].values, { search: 'Fixture', limit: 50, skip: 10 });
  assert.equal(state.calls[0].path, 'items/list');
});

test('JSON escapes controls and raw output is explicit', () => {
  let text = ''; const stream = { write: value => { text += value; } };
  output('name\x1b[2J\u009b\u202e', stream); assert.ok(!text.includes('\x1b')); assert.ok(text.includes('\\u009b')); assert.ok(text.includes('\\u202e'));
  text = ''; output('exact', stream, true); assert.equal(text, 'exact');
  assert.throws(() => output({}, stream, true)); assert.throws(() => parse(['get', id, '--raw']));
});

test('help/version need neither network nor a keychain', async () => {
  for (const args of [['--help'], ['--version']]) {
    const state = fixture(); state.context.credentialsFactory = async () => { throw new Error('Must not open'); };
    assert.equal(await main(args, state.context), 0); assert.match(state.out, /FogiPass CLI/);
  }
});

test('strict options, command separation and runtime-control environment rejection', () => {
  const parsed = parse(['--environment', 'dev', 'run', '--env', `APP_PASSWORD=${id}:password`, '--', 'node', '--version']);
  assert.deepEqual(parsed.program, ['node', '--version']); assert.equal(parsed.environment, 'dev');
  for (const args of [[], ['write'], ['login', '--name', '\n'], ['status', '--field', 'password'], ['list', '--limit', '3'], ['list', '--skip', '-1'], ['status', '--environment', 'constructor'], ['get', 'bad'], ['status', '--environment', 'dev', '--environment', 'production']]) assert.throws(() => parse(args));
  for (const name of ['PATH', 'Path', 'LD_PRELOAD', 'DYLD_INSERT_LIBRARIES', 'PYTHONPATH', 'NODE_OPTIONS', 'NAPI_RS_NATIVE_LIBRARY_PATH', 'NPM_CONFIG_USERCONFIG', 'GIT_CONFIG', 'COMSPEC']) assert.throws(() => binding(`${name}=${id}:password`));
});

test('run injects only selected fields without printing or altering parent environment', async () => {
  const state = fixture(); state.saved = saved; state.context.environment = { EXISTING: 'value' };
  state.context.child = async (program, env) => { assert.deepEqual(program, ['example', 'literal;$()']); assert.equal(env.SERVICE_PASSWORD, 'synthetic-secret'); return 7; };
  assert.equal(await main(['run', '--env', `SERVICE_PASSWORD=${id}:password`, '--', 'example', 'literal;$()'], state.context), 7);
  assert.deepEqual(state.context.environment, { EXISTING: 'value' }); assert.equal(state.out + state.err, '');
  const duplicate = fixture(); duplicate.saved = saved;
  assert.equal(await main(['run', '--env', `X=${id}:password`, '--env', `X=${id}:password`, '--', 'example'], duplicate.context), 1);
  assert.equal(duplicate.calls.length, 0);
});

test('child process uses an executable without shell interpolation', async () => {
  assert.equal(await runChild([process.execPath, '-e', 'process.exit(process.env.TEST_FIXTURE === "value;$()" ? 0 : 1)'], { ...process.env, TEST_FIXTURE: 'value;$()' }), 0);
  await assert.rejects(runChild(['example.cmd'], {}));
  await assert.rejects(runChild(['nonexistent-fogipass-test-executable'], {}), error => error.code === 'command_failed');
});

test('browser launch is fixed to authorization URLs and platform executables', () => {
  for (const platform of ['darwin', 'win32', 'linux']) {
    const [command, args] = browserCommand(device.verification_uri, platform);
    assert.ok(command); assert.ok(args.includes(device.verification_uri));
  }
  assert.throws(() => browserCommand('https://evil.invalid'));
  assert.throws(() => browserCommand(`${device.verification_uri}?code=secret`));
});

test('cancelling login does not continue polling or store credentials', async () => {
  const state = fixture([device]);
  state.context.sleep = async () => { throw new DOMException('Cancelled', 'AbortError'); };
  assert.equal(await main(['login'], state.context), 130);
  assert.equal(state.saved, null); assert.equal(state.calls.length, 1);
});

test('invalid commands and API input bounds fail before opening the keychain or revealing secrets', async () => {
  for (const args of [
    ['run', '--env', `X=${id}:password`, '--', 'unsafe.cmd'],
    ['run', '--env', `X=${id}:password`, '--', 'example', 'bad\0arg'],
    ['run', '--env', `NODE_OPTIONS=${id}:password`, '--', 'example'],
    ['get', id, '--field', 'totp'], ['get', id, '--field', ''],
    ['get', id, '--field', 'totp_seed'], ['get', id, '--field', 'passkeys'],
    ['run', '--env', `X=${id}:passkey`, '--', 'example'],
    ['list', '--skip', '100001'], ['list', '--search', 'x'.repeat(201)],
    ['login', '--name', '\u00e6'.repeat(41)],
  ]) {
    const state = fixture(); let opened = false;
    state.context.credentialsFactory = async () => { opened = true; return state.credentials; };
    assert.equal(await main(args, state.context), 1);
    assert.equal(opened, false); assert.equal(state.calls.length, 0);
  }
  assert.equal(parse(['get', id, '--field', 'address1']).field, 'address1');
});

test('a login saved while browser approval was pending is preserved; the new approval is revoked', async () => {
  const state = fixture([device, authorized, { ok: true }]); let reads = 0;
  state.credentials.load = async () => ++reads === 1 ? null : saved;
  state.credentials.save = async () => assert.fail('Must not overwrite another connection');
  assert.equal(await main(['login'], state.context), 1);
  assert.equal(state.calls.at(-1).path, 'logout');
});

test('cancellation after approval but before keychain save revokes that approval', async () => {
  const controller = new AbortController(); const state = fixture([device, authorized, { ok: true }]);
  state.context.signal = controller.signal;
  let loads = 0;
  state.credentials.load = async () => { if (++loads === 2) controller.abort(); return null; };
  state.credentials.save = async () => { state.saved = saved; };
  assert.equal(await main(['login'], state.context), 130);
  assert.equal(state.saved, null); assert.equal(state.deleted, 0); assert.equal(state.calls.at(-1).path, 'logout');
});

test('interrupted or late keychain write revokes the approval and removes only a confirmed revoked token', async () => {
  for (const mode of ['cancel', 'late', 'offline']) {
    const controller = new AbortController();
    const state = fixture([device, authorized, { ok: mode !== 'offline' }]);
    state.context.signal = controller.signal;
    state.credentials.save = async value => {
      state.saved = value;
      if (mode === 'late') state.time = 601000;
      else controller.abort();
    };
    assert.equal(await main(['login'], state.context), mode === 'late' ? 1 : 130);
    assert.equal(state.calls.at(-1).path, 'logout');
    assert.equal(state.saved, mode === 'offline' ? authorized : null);
    assert.equal(state.out, ''); assert.ok(!state.err.includes(token));
    if (mode === 'offline') assert.match(state.err, /Revoke this connection/);
  }
});

test('malformed challenges and unbound grants cannot be accepted or sent to logout', async () => {
  for (const change of [{ user_code: [device.user_code] }, { device_code: [device.device_code] }]) {
    const state = fixture([{ ...device, ...change }, authorized]);
    assert.equal(await main(['login'], state.context), 1);
    assert.equal(state.opened.length, 0); assert.equal(state.calls.length, 1);
  }
  for (const access_token of [[token], token.replaceAll('b', 'c')]) {
    const state = fixture([device, { ...authorized, access_token }]);
    assert.equal(await main(['login'], state.context), 1);
    assert.equal(state.calls.length, 2); assert.equal(state.saved, null);
  }
});

test('raw terminal output rejects control sequences; pipes and JSON preserve the original value', () => {
  for (const value of ['abc\x1b[2J', 'abc\x9b2J', 'abc\rdef', 'abc\u202edef', 'abc\b']) {
    const state = fixture();
    const terminal = { ...state.context.stdout, isTTY: true };
    assert.throws(() => output(value, terminal, true), { code: 'unsafe_terminal_output' });
    assert.equal(state.out, '');
    output(value, state.context.stdout, true);
    assert.equal(state.out, value);
    state.out = ''; output(value, terminal);
    assert.equal(JSON.parse(state.out), value); assert.ok(!state.out.includes(value));
  }
  const state = fixture();
  output('one\r\ntwo\tthree', { ...state.context.stdout, isTTY: true }, true);
  assert.equal(state.out, 'one\r\ntwo\tthree');
});

test('unsafe Node settings stop run before the keychain opens, including wildcard debugging', () => {
  const script = [
    "import { main } from './lib/cli.js';",
    "process.exitCode = await main(['run','--env','X=" + id + ":password','--',process.execPath,'-e',''],",
    "{ credentialsFactory: async () => { process.stdout.write('opened'); throw new Error(); } });",
  ].join('\n');
  for (const settings of [{ NODE_DEBUG: 'child_process' }, { NODE_DEBUG: 'child*' }, { NODE_TLS_REJECT_UNAUTHORIZED: '0' }]) {
    const env = { ...settings };
    if (process.platform === 'win32') env.SystemRoot = process.env.SystemRoot;
    const result = spawnSync(process.execPath, ['--input-type=module', '-e', script], { env, encoding: 'utf8' });
    assert.equal(result.status, 1);
    assert.equal(result.stdout, '');
    assert.match(result.stderr, /insecure_environment/);
  }
});

test('run uses one revision for different fields and never launches after a mid-read change', async t => {
  const calls = [];
  let changed = false;
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    const body = JSON.parse(options.body);
    calls.push(body);
    if (url.endsWith('items/info')) return Response.json({ status: 'success', data: { id, revision: 'v1', can_manage: false } });
    if (changed && body.field === 'password') return Response.json({ status: 'error', error_code: 'conflict' }, { status: 409 });
    return Response.json({ status: 'success', data: { value: 'sample-' + body.field } });
  });
  for (changed of [false, true]) {
    calls.length = 0;
    const state = fixture(); state.saved = { ...saved, scope: 'shared' };
    delete state.context.clientFactory;
    let started = false;
    state.context.child = async (_, env) => {
      started = true;
      assert.equal(env.USERNAME, 'sample-username'); assert.equal(env.PASS, 'sample-password');
      return 0;
    };
    const args = ['run', '--env', 'USERNAME=' + id + ':username', '--env', 'PASS=' + id + ':password', '--', 'example'];
    assert.equal(await main(args, state.context), changed ? 1 : 0);
    assert.equal(started, !changed);
    assert.deepEqual(calls.map(body => body.revision), [undefined, 'v1', 'v1']);
    if (changed) assert.equal(JSON.parse(state.err).error, 'conflict');
    assert.doesNotMatch(state.out + state.err, /sample-/);
  }
});

test('cancelling an in-flight poll still receives and revokes the approval', async t => {
  const state = fixture(); const calls = [];
  delete state.context.clientFactory;
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    const operation = url.split('/').at(-1); calls.push(operation);
    if (operation === 'poll') process.emit('SIGINT');
    options.signal.throwIfAborted();
    const data = { start: device, poll: authorized, logout: { ok: true } }[operation];
    return Response.json({ status: 'success', data });
  });
  assert.equal(await main(['login'], state.context), 130);
  assert.deepEqual(calls, ['start', 'poll', 'logout']);
  assert.equal(state.saved, null); assert.equal(state.out, '');
  assert.doesNotMatch(state.err, /automatic revocation/);
});

test('cancelled reads do not emit secrets', async () => {
  for (const command of ['get', 'totp']) {
    const state = fixture(); state.saved = saved;
    const controller = new AbortController();
    state.context.signal = controller.signal;
    state.context.clientFactory = () => ({ field: async () => {
      controller.abort(); return command === 'totp' ? { code: '123456' } : 'synthetic-secret';
    } });
    assert.equal(await main([command, id, ...(command === 'get' ? ['--field', 'password'] : []), '--raw'], state.context), 130);
    assert.equal(state.out, ''); assert.doesNotMatch(state.err, /123456|synthetic-secret/);
  }
});

test('run reuses identical fields only within one invocation and clears its temporary environment', async () => {
  const state = fixture(); state.saved = saved;
  let received;
  state.context.child = async (_, env) => {
    received = env;
    assert.equal(env.FIRST, 'synthetic-secret'); assert.equal(env.SECOND, 'synthetic-secret');
    assert.equal(env.__proto__, 'synthetic-secret'); assert.equal(Object.getPrototypeOf(env), null);
    throw new CliError('command_failed', 'Synthetic failure');
  };
  const args = ['run', '--env', `FIRST=${id}:password`, '--env', `SECOND=${id}:password`, '--env', `__proto__=${id}:password`, '--', 'example'];
  assert.equal(await main(args, state.context), 1);
  assert.equal(state.calls.length, 1); assert.deepEqual(Object.keys(received), []);
  assert.ok(!(state.out + state.err).includes('synthetic-secret'));
});

test('run never starts a child after a failed field read or cancellation', async () => {
  for (const cancel of [false, true]) {
    const state = fixture(); state.saved = saved; const controller = new AbortController();
    state.context.signal = controller.signal;
    state.context.clientFactory = () => ({ field: async () => {
      if (!cancel) throw new CliError('unavailable', 'Synthetic failure');
      controller.abort(); return 'synthetic-secret';
    } });
    state.context.child = async () => assert.fail('Must not spawn');
    assert.equal(await main(['run', '--env', `X=${id}:password`, '--', 'example'], state.context), cancel ? 130 : 1);
    assert.ok(!(state.out + state.err).includes('synthetic-secret'));
  }
});

test('cancellation waits for an actual child exit, including a child ignoring SIGTERM', { timeout: 15000 }, async () => {
  const dir = await mkdtemp(join(tmpdir(), 'fogipass-child-test-'));
  const path = join(dir, 'ready'); const controller = new AbortController();
  const script = `process.on('SIGTERM', () => {}); require('node:fs').writeFileSync(${JSON.stringify(path)}, String(process.pid)); setInterval(() => {}, 1000);`;
  const stopped = assert.rejects(runChild([process.execPath, '-e', script], { ...process.env }, controller.signal), { name: 'AbortError' });
  try {
    let pid;
    for (let attempt = 0; attempt < 200; attempt++) {
      try { pid = Number(await readFile(path, 'utf8')); break; } catch { await delay(25); }
    }
    assert.ok(pid, 'Child must become ready'); controller.abort(); await stopped;
    assert.throws(() => process.kill(pid, 0), error => error.code === 'ESRCH');
  } finally { controller.abort(); await stopped; await rm(dir, { recursive: true, force: true }); }
});

test('an already-cancelled command is never spawned', async () => {
  const controller = new AbortController(); controller.abort();
  await assert.rejects(runChild(['nonexistent-fogipass-test-executable'], {}, controller.signal), { name: 'AbortError' });
});

test('closed output pipes do not produce uncaught exceptions', async () => {
  const child = spawn(process.execPath, ['bin/fogipass.js', '--help'], { stdio: ['ignore', 'pipe', 'pipe'] });
  let error = ''; child.stderr.on('data', value => { error += value; }); child.stdout.destroy();
  const code = await new Promise(resolve => child.once('close', resolve));
  assert.equal(code, 0); assert.equal(error, '');
});
