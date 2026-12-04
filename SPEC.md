# NFT Rental V1

Deposit once, rent repeatedly. Any compatible app can use the protocol without a platform signature.

## Contracts

| Contract | Role |
| --- | --- |
| `RentalFactory` | Creates vaults and records their registration. |
| `RentalVault` | Holds one NFT between rentals and keeps payment credits and rental history. |
| `RentalLease` | Holds the NFT for one rental under fixed terms. |
| `ProtocolFeeRelay` | Forwards protocol fees from vaults to the configured recipient. |

The contracts expose no upgrade method.

## Rental cycle

1. The owner calls `CreateVault` with the NFT, daily price, day range, discounts, and `autoRelist` setting.
2. The owner waits for `VaultReady` before depositing the NFT. A [wallet batch](#wallet-batches) requires a predeployed vault.
3. Anyone except the owner can call `Rent` for whole days within the listing range, with the current revision, quoted total, required operating budget, and an unused public proof key. The first valid request reserves the rental.
4. The vault creates a lease and transfers the NFT to it. Confirmed custody starts the rental.
5. At expiry, anyone can fund `FinishLease` to return the NFT to the vault.
6. Confirmed return and payment accounting close the cycle. Once its current NFT operation resolves, the lease refunds its entire remaining balance to the renter and self-deletes. The vault relists if `autoRelist` is enabled; otherwise it pauses.

Finishing and recovery require funded transactions.

## Wallet batches

A compatible wallet can authorize multiple messages with one signature:

- **First deposit**: a relay funds and predeploys the exact vault StateInit, then the owner batches `CreateVault` and the NFT transfer.
- **Exit**: the owner batches `WithdrawNft` and `WithdrawProfit`. Either order works when the vault is ready or paused, no rental is in progress and credit is due.

Batches are not atomic. Check registration, NFT custody and payment separately. After registration, `RecoverVault` can repair a missing deposit notification without another owner signature. Rejected or skipped creation can require a fresh owner-signed retry.

## Owner controls

Only the owner can change terms, set `autoRelist`, publish a listing, or withdraw the NFT.

`SetListing` updates the daily price, day range, discounts, `autoRelist` and optional publication together. It checks the current revision and increments it once:

- `listed = null`: preserve publication state and pending owner intent.
- `listed = true`: publish a ready or paused vault with no rental cycle or custody probe pending.
- `listed = false`: pause a ready or paused vault with no rental cycle, including during a custody probe.

During a rental, use `listed = null`. The accepted price and deadline remain fixed. Changing `autoRelist` with `listed = null` preserves an open listing. `SetAutoRelist(false)` also pauses an idle listing.

`PublishListing` relists without another deposit. `WithdrawNft` requires a ready or paused vault with no current rental cycle.

Internal confirmations authenticate the sender and rental cycle. Public callers cannot end rentals early or redirect NFTs or credits.

## Pricing

The daily price is positive, and `1 <= minDays <= maxDays <= 49710`. Up to three tiers have strictly increasing day thresholds and discounts, capped at 9000 basis points (90%). Thresholds stay within the day range. The schedule stores a count and three fixed slots. Unused slots are zero.

`quotePrice(days)` returns `floor(pricePerDay * days * (10000 - discountBps) / 10000)` using the highest matching tier. It fails for invalid days. Every allowed price must be positive, and the undiscounted maximum must fit `coins`. `CreateVault`, `UpdateTerms`, and `SetListing` enforce the same rules. Recovery by proof validates them before confirming a vault.

`Rent` keeps `LeaseQuote { price, duration, proofKey }`: duration must equal whole days times 86400, and price must match the current quote exactly. Stale revisions, wrong totals and overflowing deadlines are rejected and refunded after fees. Accepted terms remain fixed for that lease.

## Payments

The vault holds the quoted rental price. On confirmed activation, it deducts 2% of the quote, rounded down to the nearest nanoton, and credits the rest to the owner. A confirmed abort before activation credits the full quote to the renter.

The vault sends any nonzero fee to its configured `ProtocolFeeRelay`. The relay pays the current recipient with the comment `Protocol fees` and returns unused forwarding funds to the renter. If the relay call bounces, the vault adds the recoverable fee amount to the owner's credit.

Only the relay admin can call `SetProtocolFeeRecipient`. The change applies to fees processed after the update, including fees from vaults already linked to the relay. Read `RentalVault.protocolFeeInfo()` for the relay address and rate, and `ProtocolFeeRelay.feeRelayInfo()` for the current recipient and admin.

Anyone can fund these payouts:

- `WithdrawProfit` pays all owner profit to the fixed vault owner.
- `ClaimRefund { beneficiary }` pays only that address's recorded refund credit.

Credits remain reserved across rentals and NFT withdrawals.
Before queuing a payout, the compute-phase balance must cover all credits, locked rent, `P_RESERVE`, and `accountingBudget()`.
A coverage shortfall throws `InsufficientCoverage` (`810`) without changing credits. Bounceable requests return the remaining value after fees.
A top-up can restore coverage after storage fees reduce the balance.

User payouts carry standard text comments: `Rent profit`, `Rent refund`, `Rent change`, `Rent payment rejected`, or `Rent closed`.

## Funding and refunds

Read `RentalVault.minimumValue(opcode, days)` for required funding. For `Rent`, it includes the quoted price and the operating budget, including fee forwarding.
For `Rent`, `days = 0` selects `minDays`. Other vault operations ignore `days`.
`RentalFactory` and `RentalLease` expose `minimumValue(opcode)`.
Quotes follow network fees and operation state.

Rejected `CreateVault` and `Rent` requests return the transferable remainder after fees.
A creation that cannot fund the vault deployment keeps a retryable reservation and refunds the remainder.
Factory and vault command refunds preserve prior balances, credits, and required reserves. A lease keeps no reserve after final closure.

Top-ups create no payer credit. Surplus claims pay fixed beneficiaries:

| Contract | Recipient | Who can claim |
| --- | --- | --- |
| Factory | Fixed funding beneficiary | That beneficiary |
| Vault | Vault owner | Owner, while idle |
| Lease | Renter | Anyone, to retry a failed final refund or reclaim surplus after the history-free emergency deadline |

## Fragment and Telegram

The [connector](fragment/) signs TON Connect proofs with the private key matching the lease's `get_public_key()`.
It checks lease identity, active period, and NFT custody before and after signing.

An app or the renter can manage the key. It authorizes authentication only.
Integrators handle app authentication and signer access. Fragment compatibility, Telegram display, and detachment are outside the contracts' scope.

## Recovery

Anyone can fund public retries and recovery calls, subject to their state requirements.
Rental history stays in the vault receipts. Lease getters work only while the lease is deployed.

### Return confirmation

A normal return uses one vault confirmation. This confirmation never clears a pending NFT operation.
If neither the matching excess nor bounce arrives, the lease stays deployed in `Closed` with its balance.
Funded reconciliation or recovery can retry the operation.

Historical recovery confirmations may bounce after lease deletion. Their value stays in vault surplus.

### Lost messages

For lost messages or insufficient gas, top up and retry without duplicating credits.
A missing NFT return notification requires funded recovery.

### Deleted contracts

- Deleted lease: `RecoverLease` restores its recorded decision and deadline from the vault's journal. It also recovers NFTs sent to a deleted lease without notification and sweeps native funds received there without bounce.
- Deleted vault or factory: recovery requires original deployment data. `RecoverVaultFromProof` is owner-only.
- Recreated vault: starts paused; the owner decides when to publish again.

Without rental history, emergency return waits until `startDeadline + duration`.
Here, `startDeadline` is reservation time + 120 seconds. This unconfirmed recovery retains its recovery reserve and does not self-delete.
Restoring NFT custody cannot reconstruct erased credits or recover spent fees.
