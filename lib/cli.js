import { parseArgs } from 'node:util';
import { hostname } from 'node:os';
import { setTimeout as delay } from 'node:timers/promises';
import { Client, ID, ORIGINS, TOKEN, VERSION, checkRuntime, hasConnectionExpiry, isScope, object, metadataList, validateField } from './client.js';
import { createCredentials } from './credentials.js';
import { CliError, invalidResponse, safeError } from './errors.js';
import { binding, openBrowser, runChild, validateProgram } from './process.js';

export const HELP = `FogiPass CLI ${VERSION} - read-only company vault access

Usage: fogipass [--environment production|dev] <command> [options]

  login [--name NAME] [--no-browser]  Approve a connection in Fogito
  status                            Show the current connection
  logout                            Revoke and remove the connection
  list [--search TEXT] [--limit N] [--skip N]
  get ITEM_ID [--field FIELD] [--raw] Metadata unless a field is explicit
  totp ITEM_ID [--raw]               Generate a code, never reveal its seed
  run --env NAME=ITEM_ID:FIELD -- executable [arguments...]

Options: --help, --version
Results are JSON. --raw deliberately prints one plaintext secret.
New approvals last until revoked (expires_at: null). Access requires a live session.
Choose the scope in Fogito. With shared scope, list and get mark incoming
items with shared_read_only: true. All CLI access is read-only.
Login uses the native OS keychain; no plaintext file fallback exists.
`;

const options = {
  environment: { type: 'string', default: 'production' }, help: { type: 'boolean', short: 'h' }, version: { type: 'boolean' },
  name: { type: 'string' }, 'no-browser': { type: 'boolean' }, search: { type: 'string' }, limit: { type: 'string' }, skip: { type: 'string' },
  field: { type: 'string' }, raw: { type: 'boolean' }, env: { type: 'string', multiple: true },
};
const commandOptions = { login: ['name', 'no-browser'], status: [], logout: [], list: ['search', 'limit', 'skip'], get: ['field', 'raw'], totp: ['raw'], run: ['env'] };
const badArgs = message => new CliError('invalid_arguments', message);

export function parse(argv) {
  const delimiter = argv.indexOf('--');
  const before = delimiter === -1 ? argv : argv.slice(0, delimiter);
  let parsed;
  try { parsed = parseArgs({ args: before, options, allowPositionals: true, strict: true, tokens: true }); }
  catch { throw badArgs('Invalid arguments. Run fogipass --help.'); }
  const { values, positionals, tokens } = parsed;
  if (values.help || values.version) return { help: values.help, version: values.version };
  const [command, ...items] = positionals;
  if (!Object.hasOwn(commandOptions, command ?? '') || !Object.hasOwn(ORIGINS, values.environment)) throw badArgs('Choose a command and environment from fogipass --help.');
  const allowed = new Set(['environment', ...commandOptions[command]]);
  const seen = new Set();
  for (const token of tokens.filter(token => token.kind === 'option')) {
    if (!allowed.has(token.name) || (seen.has(token.name) && token.name !== 'env')) throw badArgs('An option is duplicated or not valid for this command.');
    seen.add(token.name);
  }
  const expected = ['get', 'totp'].includes(command) ? 1 : 0;
  if (items.length !== expected || (expected && !ID.test(items[0]))) throw badArgs('Use a valid item ID and the arguments shown by fogipass --help.');
  if (delimiter !== -1 && command !== 'run') throw badArgs('The -- command separator is only supported by fogipass run.');
  if (command === 'get' && values.raw && !values.field) throw badArgs('--raw requires --field.');
  if (values.field !== undefined) validateField(values.field);
  const program = delimiter === -1 ? [] : argv.slice(delimiter + 1);
  if (command === 'run' && (!values.env?.length || !program.length)) throw badArgs('Use fogipass run --env VARIABLE=ITEM_ID:FIELD -- executable arguments.');
  if (command === 'run') {
    validateProgram(program);
    const names = values.env.map(value => binding(value).name).map(name => process.platform === 'win32' ? name.toUpperCase() : name);
    if (new Set(names).size !== names.length) throw badArgs('Duplicate environment variable.');
  }
  const limit = values.limit === undefined ? 20 : Number(values.limit);
  const skip = values.skip === undefined ? 0 : Number(values.skip);
  if (!/^(5|10|20|50|100)$/.test(String(limit)) || (values.limit !== undefined && String(limit) !== values.limit)
    || !Number.isSafeInteger(skip) || skip < 0 || skip > 100000 || (values.skip !== undefined && !/^\d+$/.test(values.skip))) throw badArgs('Use limit 5, 10, 20, 50 or 100 and an integer skip from 0 to 100000.');
  const name = values.name ?? `FogiPass CLI - ${hostname()}`.slice(0, 80);
  if (!name.trim() || Buffer.byteLength(name) > 80 || /[\x00-\x1f\x7f]/.test(name)) throw badArgs('Connection name must contain 1 to 80 UTF-8 bytes without control characters.');
  if (values.search !== undefined && (Buffer.byteLength(values.search) > 200 || values.search.includes('\0'))) throw badArgs('Search must contain at most 200 UTF-8 bytes and no null characters.');
  return { ...values, command, id: items[0], limit, skip, name, program };
}

export function output(value, stream, raw = false) {
  if (raw) {
    if (typeof value !== 'string') throw badArgs('Raw output requires a text value.');
    if (stream.isTTY && /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]|\r(?!\n)/.test(value)) {
      throw new CliError('unsafe_terminal_output', 'Value contains terminal controls. Use JSON or pipe --raw directly to a trusted program.');
    }
    stream.write(value);
  } else {
    // Match Python ensure_ascii so untrusted names cannot inject terminal controls.
    stream.write(`${JSON.stringify(value).replace(/[\u007f-\uffff]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`)}\n`);
  }
}

async function revoke(client) {
  try {
    const result = await client.request('logout');
    if (result?.ok !== true) throw new CliError('revocation_unconfirmed', 'Revocation was not confirmed. Retry logout or revoke the connection in FogiPass Settings.');
  } catch (error) {
    if (!(error instanceof CliError) || error.status !== 401 || error.code !== 'connection_expired') throw error;
  }
}

async function removeRevoked(credentials, token) {
  const current = await credentials.load();
  if (current === null) return;
  if (current.access_token !== token) throw new CliError('connection_changed', 'A different connection is now stored. Run fogipass status to check it.');
  await credentials.delete();
}

const expired = () => new CliError('authorization_expired', 'Authorization timed out. Run fogipass login again.');

export async function login(args, credentials, context) {
  const { clientFactory, stderr, stdout, sleep, now, browser, signal } = context;
  if (await credentials.load()) throw new CliError('already_connected', 'A connection is already stored. Run fogipass logout before connecting again.');
  await credentials.probe();
  const client = clientFactory(args.environment);
  const device = await client.request('device/start', { name: args.name, supports_shared: true, supports_persistent: true });
  const uri = `${client.origin}/fogipass/settings/connections/authorize`;
  signal.throwIfAborted();
  if (device.verification_uri !== uri || typeof device.user_code !== 'string' || !/^[A-F0-9]{4}(?:-[A-F0-9]{4}){2}$/.test(device.user_code)
    || typeof device.device_code !== 'string' || !/^[a-f0-9]{64}$/.test(device.device_code) || !Number.isInteger(device.expires_in)
    || device.expires_in < 1 || device.expires_in > 600 || device.interval !== 5) throw invalidResponse();
  stderr.write(`Open ${uri}\nEnter this code on the authorization page: ${device.user_code}\nOnly approve the login you started here. New approvals last until revoked.\n`);
  const deadline = now() + device.expires_in * 1000;
  function checkApprovalWindow() {
    signal.throwIfAborted();
    if (now() >= deadline) throw expired();
  }
  if (!args['no-browser'] && !(await browser(uri))) stderr.write('Could not open a browser. Open the URL above manually.\n');
  while (now() < deadline) {
    await sleep(5000, signal);
    checkApprovalWindow();
    let result;
    try { result = await client.request('device/poll', { device_code: device.device_code }); }
    catch (error) {
      if (error instanceof CliError && error.status === 429) { await sleep(10000, signal); continue; }
      stderr.write('Could not confirm the approval result. Check FogiPass Settings for an unused connection and revoke it.\n');
      throw error;
    }
    if (result.state === 'pending' && !Object.hasOwn(result, 'access_token')) { signal.throwIfAborted(); continue; }
    if (result.state === 'denied' && !Object.hasOwn(result, 'access_token')) throw new CliError('authorization_denied', 'The connection was not authorized.');
    const token = result.access_token;
    if (typeof token !== 'string' || !TOKEN.test(token) || !token.endsWith('.' + device.device_code)) {
      stderr.write('Invalid approval. Check FogiPass Settings for an unused connection and revoke it.\n');
      throw invalidResponse();
    }
    let writeAttempted = false;
    try {
      checkApprovalWindow();
      if (result.state !== 'authorized' || result.token_type !== 'Bearer' || result.connection_id !== token.split('.')[0]
        || !isScope(result.scope) || !hasConnectionExpiry(result)) throw invalidResponse();
      if (await credentials.load()) throw new CliError('already_connected', 'Another connection was saved during authorization. Run fogipass status before reconnecting.');
      checkApprovalWindow();
      writeAttempted = true;
      await credentials.save(result);
      checkApprovalWindow();
    }
    catch (error) {
      try { await revoke(clientFactory(args.environment, token, { cleanup: true })); }
      catch {
        stderr.write('Revoke this connection in FogiPass Settings; automatic revocation could not be confirmed.\n');
        throw error;
      }
      if (writeAttempted) {
        try { await removeRevoked(credentials, token); }
        catch { stderr.write('Approval revoked. Check the local keychain with fogipass status before reconnecting.\n'); }
      }
      throw error;
    }
    output({ connected: true, environment: args.environment, scope: result.scope, expires_at: result.expires_at }, stdout);
    return;
  }
  throw expired();
}

export async function execute(args, context) {
  checkRuntime();
  context.signal.throwIfAborted();
  const credentials = await context.credentialsFactory(args.environment);
  context.signal.throwIfAborted();
  if (args.command === 'login') return login(args, credentials, context);
  const saved = await credentials.load();
  context.signal.throwIfAborted();
  if (!object(saved) || typeof saved.access_token !== 'string' || !TOKEN.test(saved.access_token)) throw new CliError('connection_required', 'Not connected. Run fogipass login.');
  const client = context.clientFactory(args.environment, saved.access_token, { scope: saved.scope });
  if (args.command === 'logout') {
    await revoke(client);
    await removeRevoked(credentials, saved.access_token);
    output({ connected: false }, context.stdout);
  } else if (args.command === 'status') {
    const status = await client.request('status');
    const { name, owner_name, scope, expires_at } = status;
    if (typeof name !== 'string' || typeof owner_name !== 'string' || !isScope(scope) || scope !== saved.scope
      || !hasConnectionExpiry(status)) throw invalidResponse();
    if (expires_at !== saved.expires_at && (expires_at === null || saved.expires_at === null
      || Date.parse(expires_at) !== Date.parse(saved.expires_at))) throw invalidResponse();
    output({ name, owner_name, scope, expires_at }, context.stdout);
  } else if (args.command === 'list') {
    const listing = await client.request('items/list', { search: args.search ?? '', limit: args.limit, skip: args.skip });
    output(metadataList(listing, saved.scope), context.stdout);
  } else if (args.command === 'get' || args.command === 'totp') {
    const totp = args.command === 'totp';
    const result = await client.field(args.id, args.field ?? null, totp);
    context.signal.throwIfAborted();
    output(totp && args.raw ? result.code : result, context.stdout, args.raw);
  } else if (args.command === 'run') {
    const bindings = args.env.map(binding);
    const key = name => process.platform === 'win32' ? name.toUpperCase() : name;
    if (new Set(bindings.map(value => key(value.name))).size !== bindings.length) throw badArgs('Duplicate environment variable.');
    const env = Object.assign(Object.create(null), context.environment);
    const values = new Map();
    // Pin each item's first revision for this invocation. Every distinct
    // field still needs server authorization; a conflict stops the launch.
    const revisions = new Map();
    try {
      for (const { name, id, field } of bindings) {
        context.signal.throwIfAborted();
        const lookup = `${id}:${field}`;
        if (!values.has(lookup)) values.set(lookup, await client.field(id, field, false, revisions));
        const value = values.get(lookup);
        if (typeof value !== 'string' || value.includes('\0')) throw badArgs('This field cannot be passed as an environment variable.');
        for (const existing of Object.keys(env)) if (key(existing) === key(name)) delete env[existing];
        env[name] = value;
      }
      context.signal.throwIfAborted();
      return await context.child(args.program, env, context.signal);
    } finally {
      for (const { name } of bindings) delete env[name];
      values.clear();
      revisions.clear();
    }
  }
}

export async function main(argv, overrides = {}) {
  const controller = new AbortController();
  const stop = () => controller.abort();
  const context = {
    stdout: process.stdout, stderr: process.stderr, environment: process.env, signal: controller.signal,
    credentialsFactory: createCredentials,
    clientFactory: (environment, token, { cleanup, scope } = {}) => new Client(environment, token ?? null, { scope, signal: cleanup ? undefined : controller.signal }),
    sleep: (ms, signal) => delay(ms, undefined, { signal }), now: () => performance.now(), browser: openBrowser, child: runChild,
    ...overrides,
  };
  process.once('SIGINT', stop);
  process.once('SIGTERM', stop);
  try {
    const args = parse(argv);
    if (args.help) { context.stdout.write(HELP); return 0; }
    if (args.version) { context.stdout.write(`FogiPass CLI ${VERSION}\n`); return 0; }
    return (await execute(args, context)) ?? 0;
  } catch (error) {
    output(safeError(error), context.stderr);
    return controller.signal.aborted || error?.name === 'AbortError' ? 130 : 1;
  } finally {
    process.off('SIGINT', stop);
    process.off('SIGTERM', stop);
  }
}
