import { readFile, writeFile, lstat, mkdir } from 'node:fs/promises';
import { dirname } from 'node:path';
import nacl from 'tweetnacl';
import { connect } from './connection.mjs';

const usage = 'keygen <new-key-file> | connect <link-file> <account-file> <key-file>';

async function generateKey(file) {
  await mkdir(dirname(file), { recursive: true, mode: 0o700 });
  const pair = nacl.sign.keyPair();
  try {
    const publicKey = Buffer.from(pair.publicKey).toString('hex');
    const secretKey = Buffer.from(pair.secretKey).toString('hex');
    await writeFile(file, JSON.stringify({ publicKey, secretKey }) + '\n', {
      mode: 0o600, flag: 'wx'
    });
    return { publicKey };
  } finally {
    pair.secretKey.fill(0);
  }
}

async function loadKey(file) {
  const stat = await lstat(file);
  if (!stat.isFile() || (stat.mode & 0o077)) {
    throw Error('Key file must be a regular file with mode 600');
  }
  let key;
  try {
    key = JSON.parse(await readFile(file, 'utf8'));
  } catch {
    throw Error('Invalid proof key file');
  }
  if (!/^[a-f\d]{128}$/i.test(key?.secretKey || '')) {
    throw Error('Invalid proof key file');
  }
  const secret = Buffer.from(key.secretKey, 'hex');
  const expected = nacl.sign.keyPair.fromSeed(secret.subarray(0, 32));
  try {
    const validSecret = Buffer.from(expected.secretKey).equals(secret);
    const validPublic = Buffer.from(expected.publicKey).toString('hex') === key.publicKey;
    if (!validSecret || !validPublic) throw Error('Invalid proof key pair');
    return secret;
  } catch (error) {
    secret.fill(0);
    throw error;
  } finally {
    expected.secretKey.fill(0);
  }
}

async function runConnection([linkFile, accountFile, keyFile]) {
  const secret = await loadKey(keyFile);
  try {
    return await connect({
      link: await readFile(linkFile, 'utf8'),
      account: JSON.parse(await readFile(accountFile, 'utf8')),
      sign: hash => nacl.sign.detached(hash, secret),
      rpcUrl: process.env.TON_RPC_URL,
      apiKey: process.env.TON_RPC_API_KEY
    });
  } finally {
    secret.fill(0);
  }
}

async function main() {
  const [command, ...args] = process.argv.slice(2);
  if (command === '--help') {
    console.log([
      usage,
      'Account JSON: address, publicKey, walletStateInit (original RentalLease StateInit, base64).',
      'Generate the proof key before Rent. The app supplies the account JSON after activation.',
      'A successful send confirms bridge delivery, not Fragment authentication.'
    ].join('\n'));
    return;
  }
  let result;
  if (command === 'keygen' && args.length === 1) result = await generateKey(args[0]);
  else if (command === 'connect' && args.length === 3) result = await runConnection(args);
  else throw Error('Usage: ' + usage);
  console.log(JSON.stringify(result));
}

main().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
