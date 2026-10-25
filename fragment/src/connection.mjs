import { createHash, randomBytes } from 'node:crypto';
import nacl from 'tweetnacl';
import { Address, Cell, contractAddress, loadStateInit } from '@ton/core';

const manifest = 'https://fragment.com/tonconnect-manifest.json';
const ACTIVE = 2;
const ACTIVATED = 1;
const sha256 = value => createHash('sha256').update(value).digest();
const hexKey = value => typeof value === 'string' && /^[a-f\d]{64}$/i.test(value);

export function parseLink(value) {
  if (typeof value !== 'string' || value.length > 16384) throw Error('Invalid connection link');
  const link = new URL(value.trim());
  if (link.protocol !== 'tc:' || link.searchParams.get('v') !== '2' || link.searchParams.has('e')) {
    throw Error('Only TON Connect v2 authentication links are supported');
  }
  for (const name of link.searchParams.keys()) {
    if (link.searchParams.getAll(name).length !== 1) throw Error('Duplicate link parameter');
  }
  const client = link.searchParams.get('id');
  const shared = hexKey(client)
    ? nacl.scalarMult(new Uint8Array(32).fill(1), Buffer.from(client, 'hex'))
    : null;
  if (!shared?.some(byte => byte !== 0)) {
    throw Error('Invalid client identifier');
  }
  const request = JSON.parse(link.searchParams.get('r'));
  if (request?.manifestUrl !== manifest) throw Error('Only Fragment is supported');
  if (!Array.isArray(request.items) || request.items.length !== 2 ||
      request.items.filter(item => item?.name === 'ton_addr').length !== 1 ||
      request.items.filter(item => item?.name === 'ton_proof').length !== 1) {
    throw Error('Only address and proof requests are supported');
  }
  const payload = request.items.find(item => item.name === 'ton_proof').payload;
  if (typeof payload !== 'string' || !payload || Buffer.byteLength(payload) > 1024) {
    throw Error('Invalid proof challenge');
  }
  return { client, payload };
}

function readAccount(account) {
  if (!hexKey(account?.publicKey) || typeof account.address !== 'string' ||
      typeof account.walletStateInit !== 'string' ||
      account.walletStateInit.length > 131072) throw Error('Invalid rental account');
  if (Address.isFriendly(account.address) && Address.parseFriendly(account.address).isTestOnly) {
    throw Error('Only mainnet is supported');
  }
  const address = Address.parse(account.address);
  if (address.workChain !== 0) throw Error('Only mainnet basechain rentals are supported');
  const cells = Cell.fromBoc(Buffer.from(account.walletStateInit, 'base64'));
  if (cells.length !== 1) throw Error('Invalid StateInit');
  const initSlice = cells[0].beginParse();
  const init = loadStateInit(initSlice);
  initSlice.endParse();
  if (!init.code || !init.data || !contractAddress(0, init).equals(address)) {
    throw Error('StateInit does not match the account address');
  }
  const boot = init.data.beginParse();
  if (boot.loadUint(8) !== 0 || boot.remainingBits !== 0 || boot.remainingRefs !== 1) {
    throw Error('Expected the original RentalLease initialization data');
  }
  const identity = boot.loadRef().beginParse();
  identity.loadAddress();
  const nft = identity.loadAddress().toRawString();
  identity.loadUintBig(64);
  identity.loadUintBig(64);
  const startDeadline = identity.loadUint(32);
  identity.loadRef();
  const quote = identity.loadRef().beginParse();
  quote.loadCoins();
  const duration = quote.loadUint(32);
  const proofKey = quote.loadUintBig(256).toString(16).padStart(64, '0');
  identity.endParse();
  quote.endParse();
  if (proofKey !== account.publicKey.toLowerCase()) throw Error('StateInit proof key mismatch');
  return {
    account: {
      address: address.toRawString(),
      publicKey: proofKey,
      walletStateInit: account.walletStateInit
    },
    nft, startDeadline, duration, code: init.code, boot: init.data
  };
}

export function validateAccount(account) {
  return readAccount(account).account;
}

function decodeCell(value) {
  if (typeof value !== 'string' || value.length > 131072) {
    throw Error('Invalid on-chain cell');
  }
  const cells = Cell.fromBoc(Buffer.from(value, 'base64'));
  if (cells.length !== 1) throw Error('Invalid on-chain cell');
  return cells[0];
}

function readClock(now) {
  const value = now();
  if (!Number.isSafeInteger(value) || value < 0) throw Error('Invalid clock');
  return value;
}

function createRpc({ fetchImpl, rpcUrl, apiKey }) {
  return async (method, params) => {
    const response = await fetchImpl(rpcUrl, {
      method: 'POST',
      signal: AbortSignal.timeout(20000),
      headers: {
        'content-type': 'application/json',
        ...(apiKey ? { 'X-API-Key': apiKey } : {})
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params })
    });
    if (!response.ok) throw Error('Unable to verify rental state');
    const data = await response.json();
    if (!data || data.error || data.ok === false || !data.result) {
      throw Error('Unable to verify rental state');
    }
    return data.result;
  };
}

function activeLease(info, rental, now) {
  if (info.state !== 'active' || !decodeCell(info.code).equals(rental.code)) {
    throw Error('Rental account is inactive or its code changed');
  }
  const state = decodeCell(info.data).beginParse();
  if (state.loadUint(8) !== 1 || !state.loadRef().equals(rental.boot)) {
    throw Error('Rental state does not match its original identity');
  }
  const phase = state.loadUint(8);
  const initialized = state.loadBit();
  const startDeadline = state.loadUint(32);
  const decision = state.loadUint(8);
  const startedAt = state.loadUint(32);
  const expiresAt = state.loadUint(32);
  state.loadUintBig(56);
  state.loadUintBig(64);
  state.loadBit();
  state.endParse();
  if (phase !== ACTIVE || !initialized || decision !== ACTIVATED ||
      startDeadline !== rental.startDeadline || startedAt <= 0 ||
      startedAt >= startDeadline || rental.duration <= 0 ||
      expiresAt !== startedAt + rental.duration || now < startedAt || now >= expiresAt) {
    throw Error('Rental is not active or has expired');
  }
  return expiresAt;
}

function stackInteger(item) {
  if (item?.[0] !== 'num' || typeof item[1] !== 'string' ||
      !/^-?(?:0x[\da-f]+|\d+)$/i.test(item[1])) throw Error('Invalid on-chain integer');
  return item[1].startsWith('-') ? -BigInt(item[1].slice(1)) : BigInt(item[1]);
}

async function verifyRental(rpc, rental, now) {
  const info = await rpc('getAddressInformation', { address: rental.account.address });
  const expiresAt = activeLease(info, rental, readClock(now));
  const result = await rpc('runGetMethod', {
    address: rental.nft, method: 'get_nft_data', stack: []
  });
  const initialized = result.stack?.[0];
  const owner = result.stack?.[3];
  if (result.exit_code !== 0 || initialized?.[0] !== 'num' ||
      stackInteger(initialized) !== -1n || !['slice', 'cell'].includes(owner?.[0])) {
    throw Error('Unable to verify NFT ownership');
  }
  const value = decodeCell(owner[1]?.bytes).beginParse();
  const holder = value.loadAddress();
  value.endParse();
  if (!holder.equals(Address.parse(rental.account.address))) {
    throw Error('Rental no longer holds the NFT');
  }
  if (readClock(now) >= expiresAt) throw Error('Rental has expired');
}

export function proofHash(address, payload, timestamp) {
  const parsed = Address.parse(address);
  const domain = Buffer.from('fragment.com');
  const wc = Buffer.alloc(4);
  const length = Buffer.alloc(4);
  const time = Buffer.alloc(8);
  wc.writeInt32BE(parsed.workChain);
  length.writeUInt32LE(domain.length);
  time.writeBigUInt64LE(BigInt(timestamp));
  const body = Buffer.concat([Buffer.from('ton-proof-item-v2/'), wc, parsed.hash,
    length, domain, time, Buffer.from(payload)]);
  return sha256(Buffer.concat([Buffer.from([255, 255]), Buffer.from('ton-connect'), sha256(body)]));
}

async function signProof(checked, payload, sign, timestamp) {
  const digest = proofHash(checked.address, payload, timestamp);
  const signature = Buffer.from(await sign(digest));
  if (signature.length !== 64 || !nacl.sign.detached.verify(
    digest, signature, Buffer.from(checked.publicKey, 'hex')
  )) throw Error('Signer does not match the rental proof key');
  return {
    timestamp,
    domain: { lengthBytes: 12, value: 'fragment.com' },
    signature: signature.toString('base64'),
    payload
  };
}

function encryptConnection(request, checked, proof) {
  const event = {
    event: 'connect', id: 1,
    payload: {
      items: [
        { name: 'ton_addr', network: '-239', ...checked },
        { name: 'ton_proof', proof }
      ],
      device: {
        platform: 'linux', appName: 'telegram', appVersion: 'telerent-0.1.0',
        maxProtocolVersion: 2, features: []
      }
    }
  };
  const session = nacl.box.keyPair();
  try {
    const nonce = randomBytes(24);
    const encrypted = nacl.box(
      Buffer.from(JSON.stringify(event)), nonce,
      Buffer.from(request.client, 'hex'), session.secretKey
    );
    return { client: request.client, sender: Buffer.from(session.publicKey).toString('hex'),
      message: Buffer.concat([nonce, Buffer.from(encrypted)]).toString('base64') };
  } finally {
    session.secretKey.fill(0);
  }
}

export async function prepareConnection({
  link, account, sign, fetchImpl = fetch,
  rpcUrl = 'https://toncenter.com/api/v2/jsonRPC', apiKey,
  now = () => Math.floor(Date.now() / 1000)
}) {
  const request = parseLink(link);
  const rental = readAccount(account);
  const rpc = createRpc({ fetchImpl, rpcUrl, apiKey });
  await verifyRental(rpc, rental, now);
  const proof = await signProof(rental.account, request.payload, sign, readClock(now));
  await verifyRental(rpc, rental, now);
  return encryptConnection(request, rental.account, proof);
}

export async function connect(options) {
  const fetchImpl = options.fetchImpl ?? fetch;
  const account = validateAccount(options.account);
  const prepared = await prepareConnection({ ...options, account });
  const bridge = new URL('https://bridge.tonapi.io/bridge/message');
  bridge.search = new URLSearchParams({
    client_id: prepared.sender, to: prepared.client, ttl: '300'
  }).toString();
  const sent = await fetchImpl(bridge, {
    method: 'POST', body: prepared.message, signal: AbortSignal.timeout(20000)
  });
  if (!sent.ok) throw Error('Fragment bridge rejected the connection event');
  const body = await sent.text();
  if (body) {
    const result = JSON.parse(body);
    if (!result || typeof result !== 'object' || Array.isArray(result) ||
        result.error || result.ok === false ||
        (result.status_code !== undefined && result.status_code !== 200)) {
      throw Error('Fragment bridge rejected the connection event');
    }
  }
  return { sent: true, address: account.address };
}
