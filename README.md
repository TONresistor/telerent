# TeleRent

Permissionless rentals for Telegram collectibles, built with Tolk and Acton.
Designed for collectibles used through Fragment, such as Telegram gifts.
Deposit once and rent repeatedly, using any compatible app or tool.

> [!WARNING]
> **No external audit.** Internally reviewed and tested with Acton, including mainnet forks. Use at your own risk.

## Permissionless access

Anyone can create a vault, rent under the owner's terms, or fund a return after expiry. No TeleRent approval or platform signature is required.
NFT custody and payments follow the contracts' rules without a central custodian. This does not remove contract bugs or network and storage costs.

## Contracts

- **RentalFactory** creates permanent vaults and tracks their registration.
- **RentalVault** holds the NFT between rentals and tracks credits and receipts.
- **RentalLease** holds the NFT during a single rental.

## How it works

1. The owner sets the rental terms and deposits the NFT into a vault.
2. A renter chooses the number of days and pays the rental price plus the required transaction budget.
3. The NFT moves into a contract for that rental. The rental starts once the contract confirms it holds the NFT.
4. After expiry, anyone can pay for the transaction that returns the NFT to the vault.
5. Once the return is complete, funds left in the rental contract go to the renter. The owner can rent the NFT again without another deposit.

A compatible app can combine setup and deposit into [one wallet approval](SPEC.md#wallet-batches).
Returning the NFT requires a transaction from an app or another caller. It does not happen automatically when time runs out.

## Owner controls

- Set the daily price, rental length limits, and up to three discounts for longer rentals.
- Relist automatically after each return, or pause the listing and relist it later without another deposit.
- Change terms for future rentals without affecting an ongoing rental.
- Withdraw the NFT when the vault is listed or paused and no rental is in progress.

Earnings can be collected once a rental starts, without waiting for it to end.
Anyone can pay the transaction fees to release earnings or refunds. The funds go to the owner or renter who is owed them.
A top-up may be needed if storage fees reduce the vault's balance.

## Fragment and Telegram

Use the connector to request a Fragment connection during an active rental. The NFT stays in the rental contract.

The app or renter manages the sign-in key. It cannot move the NFT or withdraw rental funds.
If an app holds the key, the renter trusts it with Fragment sign-in. Renters can instead manage their own key with a compatible connector.
Each rental needs a key not previously used in that vault.

Gift display on Telegram and its removal depend on Fragment and Telegram, outside the rental contracts.

## Recovery and limits

Lost messages and insufficient gas can be handled through funded retries.
Recovery after contract deletion requires the appropriate journal or original deployment data.
`RecoverLease` uses the vault journal to recover NFTs or native funds sent to a deleted lease.
If an NFT operation produces neither excess nor bounce, the lease stays deployed with its balance until a funded retry resolves it.
A recreated vault starts paused. Erased credit records and consumed fees cannot be recovered automatically.
The contracts expose no upgrade method.

## Development

Requires Acton 1.2.1 for `contracts/` and Node.js 20+ for `fragment/`.

```sh
cd contracts
acton init --stdlib-only
acton build
acton fmt --check
acton check
RAYON_NUM_THREADS=1 acton test tests --fork-net mainnet \
  --fork-block-number 100413906 --fuzz-seed 20261023
cd ..
```

## Fragment connector

The connector supports mainnet basechain accounts only and rejects addresses marked as testnet.

From the repository root:

```sh
cd fragment
npm ci --ignore-scripts
npm test
npm run keygen -- .local/proof-key.json
```

Use the printed public key when calling `Rent`. Keep the private key file private.
After activation, your app must export `.local/account.json` with these public fields:

- `address`: the rental contract address.
- `publicKey`: its 64-character hexadecimal proof key.
- `walletStateInit`: its original StateInit, encoded as base64.

The CLI does not create rentals or build this account file.
Copy a fresh Fragment TonConnect link into `.local/link.txt`, then run from `fragment/`:

```sh
npm run connect -- .local/link.txt .local/account.json .local/proof-key.json
cd ..
```

This sends an encrypted authentication event, not a blockchain transaction.
`sent: true` confirms bridge acceptance, not receipt by Fragment or successful login.
The connector currently reports `telegram` as its TonConnect application identifier.
A live Fragment check with `RentalLease` is still required. The connector checks that the rental is active and holds the NFT. The integrator manages app authentication and signer access.

## Testing and CI

Tests use real NFTs from a mainnet fork and run locally without broadcasting transactions.
GitHub Actions runs Acton checks and connector tests on pull requests and pushes to `main`.
Mutation testing is manual, for one contract or all three.

See [SPEC.md](SPEC.md) for the complete rules and recovery conditions.
