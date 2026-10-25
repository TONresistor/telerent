import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, verify } from 'node:crypto';
import { mkdtemp, readFile, stat, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import nacl from 'tweetnacl';
import { Address, Cell, beginCell, contractAddress, storeStateInit } from '@ton/core';
import { connect as connectActual, parseLink, prepareConnection as prepareActual, proofHash, validateAccount } from '../src/connection.mjs';

const signer = nacl.sign.keyPair.fromSeed(new Uint8Array(32).fill(7));
const peer = nacl.box.keyPair();
const address = contractAddress(0, { code: beginCell().storeUint(1, 1).endCell(), data: beginCell().endCell() });
const quote = beginCell().storeCoins(1n).storeUint(3600, 32).storeBuffer(Buffer.from(signer.publicKey)).endCell();
const identity = beginCell().storeAddress(address).storeAddress(address).storeUint(1, 64).storeUint(0, 64).storeUint(2000000120, 32)
  .storeRef(beginCell().storeAddress(address).storeAddress(address).endCell()).storeRef(quote).endCell();
const init = { code: beginCell().storeUint(3, 2).endCell(), data: beginCell().storeUint(0, 8).storeRef(identity).endCell() };
const account = { address: contractAddress(0, init).toRawString(), publicKey: Buffer.from(signer.publicKey).toString('hex'),
  walletStateInit: beginCell().store(storeStateInit(init)).endCell().toBoc().toString('base64') };
function link(change = {}) {
  return 'tc://?' + new URLSearchParams({ v: '2', id: Buffer.from(peer.publicKey).toString('hex'), r: JSON.stringify({
    manifestUrl: 'https://fragment.com/tonconnect-manifest.json', items: [{ name: 'ton_addr' }, { name: 'ton_proof', payload: 'challenge' }], ...change }) });
}
const sign = hash => nacl.sign.detached(hash, signer.secretKey);

const NOW = 2000000100;
function leaseState(overrides = {}) {
  const state = { prefix: 1, phase: 2, initialized: true, startDeadline: 2000000120,
    decision: 1, startedAt: 2000000000, expiresAt: 2000003600, boot: init.data, ...overrides };
  return beginCell().storeUint(state.prefix, 8).storeRef(state.boot)
    .storeUint(state.phase, 8).storeBit(state.initialized).storeUint(state.startDeadline, 32)
    .storeUint(state.decision, 8).storeUint(state.startedAt, 32).storeUint(state.expiresAt, 32)
    .storeUint(0, 56).storeUint(0, 64).storeBit(false).endCell().toBoc().toString('base64');
}
function chainFetch({ getLease = () => ({}), getOwner = () => account.address, bridge = '{"status_code":200}' } = {}) {
  let leases = 0;
  let owners = 0;
  return async (url, options) => {
    if (String(url).startsWith('https://bridge.tonapi.io/bridge/message?')) {
      return { ok: true, text: async () => bridge };
    }
    const request = JSON.parse(options.body);
    let result;
    if (request.method === 'getAddressInformation') {
      assert.equal(request.params.address, account.address);
      result = { state: 'active', code: init.code.toBoc().toString('base64'),
        data: leaseState(), ...getLease(++leases) };
    } else {
      assert.equal(request.method, 'runGetMethod');
      assert.equal(request.params.method, 'get_nft_data');
      assert.equal(request.params.address, address.toRawString());
      const owner = beginCell().storeAddress(Address.parse(getOwner(++owners))).endCell().toBoc().toString('base64');
      result = { exit_code: 0, stack: [['num', '-0x1'], ['num', '0x0'],
        ['slice', { bytes: owner }], ['slice', { bytes: owner }], ['cell', { bytes: owner }]] };
    }
    return { ok: true, json: async () => ({ result }) };
  };
}
const prepareConnection = options => prepareActual({ fetchImpl: chainFetch(), now: () => NOW, ...options });
const connect = options => connectActual({ fetchImpl: chainFetch(), now: () => NOW, ...options });


test('encrypted event decrypts on the intended peer and its signature verifies with Node crypto', async () => {
  const connection = await prepareConnection({ link: link(), account, sign, now: () => 2000000000 });
  const data = Buffer.from(connection.message, 'base64');
  const opened = nacl.box.open(data.subarray(24), data.subarray(0, 24), Buffer.from(connection.sender, 'hex'), peer.secretKey);
  assert.ok(opened);
  const event = JSON.parse(Buffer.from(opened));
  assert.equal(event.event, 'connect');
  assert.equal(event.payload.device.appName, 'telegram');
  assert.deepEqual(event.payload.device.features, []);
  assert.equal(event.payload.items[0].address, account.address);
  const proof = event.payload.items[1].proof;
  assert.equal(proof.payload, 'challenge');
  assert.equal(proof.domain.lengthBytes, Buffer.byteLength('fragment.com'));
  const pub = createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(signer.publicKey)]), format: 'der', type: 'spki' });
  assert.ok(verify(null, proofHash(account.address, 'challenge', proof.timestamp), pub, Buffer.from(proof.signature, 'base64')));
  assert.equal(JSON.stringify(event).includes(Buffer.from(signer.secretKey).toString('hex')), false);
});

test('proof is bound to address, challenge and timestamp', () => {
  const hash = proofHash(account.address, 'challenge', 2000000000);
  assert.notDeepEqual(hash, proofHash(address.toRawString(), 'challenge', 2000000000));
  assert.notDeepEqual(hash, proofHash(account.address, 'different', 2000000000));
  assert.notDeepEqual(hash, proofHash(account.address, 'challenge', 2000000001));
});

test('foreign manifests, embedded transactions and duplicate parameters are rejected', () => {
  assert.throws(() => parseLink(link({ manifestUrl: 'https://evil.example/tonconnect-manifest.json' })));
  assert.throws(() => parseLink(link() + '&e=anything'));
  assert.throws(() => parseLink(link() + '&id=' + 'a'.repeat(64)));
  assert.throws(() => parseLink(link().replace('v=2', 'v=3')));
  assert.throws(() => parseLink(link({ items: [{ name: 'ton_addr' }, { name: 'sendTransaction' }] })));
  assert.throws(() => parseLink(link({ items: [{ name: 'ton_addr' }, { name: 'ton_proof', payload: '' }] })));
});

test('mismatched StateInit, proof key and signer fail before any connection is published', async () => {
  assert.throws(() => validateAccount({ ...account, address: address.toRawString() }));
  assert.throws(() => validateAccount({ ...account, publicKey: 'a'.repeat(64) }));
  const other = nacl.sign.keyPair();
  await assert.rejects(prepareConnection({ link: link(), account, sign: hash => nacl.sign.detached(hash, other.secretKey) }));
});

test('active state and NFT custody are verified before signing and checked again before publishing', async () => {
  const order = [];
  const provider = chainFetch();
  const result = await connect({ link: link(), account,
    sign: hash => { order.push('sign'); return sign(hash); },
    fetchImpl: async (url, options) => {
      order.push(String(url).includes('/bridge/message') ? 'bridge' : JSON.parse(options.body).method);
      return provider(url, options);
    }
  });
  assert.equal(result.sent, true);
  assert.deepEqual(order, ['getAddressInformation', 'runGetMethod', 'sign',
    'getAddressInformation', 'runGetMethod', 'bridge']);
});

test('wrong code and NFT custody never sign or send', async () => {
  for (const options of [
    { getLease: () => ({ code: beginCell().endCell().toBoc().toString('base64') }) },
    { getOwner: () => address.toRawString() }
  ]) {
    let signatures = 0;
    let bridge = 0;
    const provider = chainFetch(options);
    await assert.rejects(connect({ link: link(), account,
      sign: hash => { signatures++; return sign(hash); },
      fetchImpl: async (url, options) => {
        if (String(url).includes('/bridge/message')) bridge++;
        return provider(url, options);
      }
    }));
    assert.equal(signatures, 0);
    assert.equal(bridge, 0);
  }
});

test('keygen creates private files, exposes only a public key and never overwrites an existing key', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'rental-proof-'));
  const file = join(dir, 'key.json');
  try {
    const stdout = execFileSync(process.execPath, ['src/cli.mjs', 'keygen', file], { encoding: 'utf8' });
    const stored = JSON.parse(await readFile(file, 'utf8'));
    assert.deepEqual(JSON.parse(stdout), { publicKey: stored.publicKey });
    assert.equal((await stat(file)).mode & 0o777, 0o600);
    assert.throws(() => execFileSync(process.execPath, ['src/cli.mjs', 'keygen', file], { stdio: 'pipe' }));
    assert.equal(JSON.parse(await readFile(file, 'utf8')).secretKey, stored.secretKey);
  } finally { await rm(dir, { recursive: true }); }
});

test('proof hash matches an independently computed SHA-256/struct vector', () => {
  assert.equal(proofHash('0:' + '00'.repeat(32), 'hello', 1700000000).toString('hex'),
    '42183b623bd82314774c305e7ac3b133ed0fda70b02be2fddfb9475927c0342a');
});

test('low-order session keys are rejected before signing', async () => {
  let signatures = 0;
  for (const key of ['00'.repeat(32), '01' + '00'.repeat(31)]) {
    const input = new URL(link());
    input.searchParams.set('id', key);
    await assert.rejects(prepareConnection({ link: input.href, account, sign: hash => { signatures++; return sign(hash); } }));
  }
  assert.equal(signatures, 0);
});

test('HTTP 200 bridge errors and explicit rejections are not acknowledged', async () => {
  for (const bridge of ['{"error":"rejected"}', '{"ok":false}', 'null', '[]', '{"status_code":400}']) {
    await assert.rejects(connect({ link: link(), account, sign, fetchImpl: chainFetch({ bridge }) }));
  }
});

test('CLI rejects exposed key files, symlinks and malformed private JSON without leaking it', async () => {
  const { chmod, symlink, writeFile } = await import('node:fs/promises');
  const dir = await mkdtemp(join(tmpdir(), 'rental-proof-guards-'));
  const file = join(dir, 'key.json');
  const alias = join(dir, 'alias.json');
  function rejected(path) {
    try {
      execFileSync(process.execPath, ['src/cli.mjs', 'connect', 'missing-link', 'missing-account', path], { encoding: 'utf8', stdio: 'pipe' });
      assert.fail('Expected rejection');
    } catch (error) {
      assert.equal(error.status, 1);
      assert.equal(error.stdout, '');
      assert.ok(!error.stderr.includes('private-marker'));
      return error.stderr;
    }
  }
  try {
    execFileSync(process.execPath, ['src/cli.mjs', 'keygen', file], { stdio: 'pipe' });
    await chmod(file, 0o644);
    assert.match(rejected(file), /mode 600/);
    await chmod(file, 0o600);
    await symlink(file, alias);
    assert.match(rejected(alias), /regular file/);
    await writeFile(file, '{private-marker');
    assert.match(rejected(file), /Invalid proof key file/);
  } finally { await rm(dir, { recursive: true }); }
});

test('all non-active lease phases and inconsistent decisions fail before signing', async () => {
  const states = [
    ...[0, 1, 3, 4, 5].map(phase => ({ phase })),
    { initialized: false }, { decision: 0 }, { decision: 2 },
    { startDeadline: 2000000121 }, { startedAt: 0 },
    { startedAt: 2000000120 }, { expiresAt: 2000003601 }
  ];
  for (const state of states) {
    let signatures = 0;
    await assert.rejects(prepareConnection({ link: link(), account,
      sign: hash => { signatures++; return sign(hash); },
      fetchImpl: chainFetch({ getLease: () => ({ data: leaseState(state) }) })
    }));
    assert.equal(signatures, 0, JSON.stringify(state));
  }
});

test('expiry is exclusive and future start times are rejected', async () => {
  for (const time of [1999999999, 2000003600, 2000003601]) {
    let signatures = 0;
    await assert.rejects(connect({ link: link(), account, now: () => time,
      sign: hash => { signatures++; return sign(hash); }
    }));
    assert.equal(signatures, 0);
  }
  await connect({ link: link(), account, sign, now: () => 2000003599 });
});

test('deleted, frozen, boot-only and malformed accounts fail closed', async () => {
  for (const info of [
    { state: 'frozen' }, { state: 'uninitialized' },
    { data: init.data.toBoc().toString('base64') },
    { data: 'invalid' },
    { data: leaseState({ boot: beginCell().endCell() }) }
  ]) {
    let signatures = 0;
    await assert.rejects(connect({ link: link(), account,
      sign: hash => { signatures++; return sign(hash); },
      fetchImpl: chainFetch({ getLease: () => info })
    }));
    assert.equal(signatures, 0);
  }
});

test('lease closing, NFT leaving or expiry during signing prevents publication', async () => {
  for (const change of ['phase', 'owner', 'time']) {
    let signed = false;
    let sent = 0;
    const provider = chainFetch({
      getLease: () => signed && change === 'phase' ? { data: leaseState({ phase: 4 }) } : {},
      getOwner: () => signed && change === 'owner' ? address.toRawString() : account.address
    });
    await assert.rejects(connect({ link: link(), account,
      now: () => signed && change === 'time' ? 2000003600 : NOW,
      sign: async hash => { signed = true; return sign(hash); },
      fetchImpl: async (url, options) => {
        if (String(url).includes('/bridge/message')) sent++;
        return provider(url, options);
      }
    }));
    assert.equal(signed, true);
    assert.equal(sent, 0, change);
  }
});

test('RPC failures and malformed NFT getter values never sign', async () => {
  for (const invalid of [
    { ok: false },
    { ok: true, json: async () => ({ error: 'unavailable' }) },
    { ok: true, json: async () => ({ result: { exit_code: 9, stack: [] } }) },
    { ok: true, json: async () => ({ result: { exit_code: 0, stack: [['num', '0x0']] } }) },
    { ok: true, json: async () => ({ result: { exit_code: 0, stack: [['num', '-0x1'], [], [], ['slice', { bytes: 'bad' }]] } }) }
  ]) {
    let signatures = 0;
    const valid = chainFetch();
    await assert.rejects(connect({ link: link(), account,
      sign: hash => { signatures++; return sign(hash); },
      fetchImpl: async (url, options) => JSON.parse(options.body).method === 'runGetMethod'
        ? invalid : valid(url, options)
    }));
    assert.equal(signatures, 0);
  }
});

test('LeaseState layout matches native Tolk serialization', () => {
  const native = Cell.fromBase64('te6ccgEBBQEA7gABPQECu5rKPAC7msoAO5rRCAAAAAAAAAAAAAAAAAAAACABAQIAAgKtgBMwvodn+1ypukR555kk23ef0eZuBWANb9Zq1COVcrK/UAJmF9Ds/2uVN0iPPPMkm27z+jzNwKwBrfrNWoRyrlZX6AAAAAAAAAAEAAAAAAAAAAHc1lHiBAMASxAQAADhDqSmxj4pxSCr71UHsTLsX5lUd2rr6+e5JCHuppFEbSLIAIWAEzC+h2f7XKm6RHnnmSTbd5/R5m4FYA1v1mrUI5Vysr9QAmYX0Oz/a5U3SI888ySbbvP6PM3ArAGt+s1ahHKuVlfq');
  assert.ok(native.equals(Cell.fromBase64(leaseState())));
});
