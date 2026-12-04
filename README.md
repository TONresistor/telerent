# TeleRent

Rent out your Telegram collectibles, or rent one for a few days. TeleRent works with any compatible app and requires no approval from TeleRent to list or rent a collectible.

## For owners

Deposit your collectible once. Set a daily price, choose how long people can rent it, and offer discounts for longer rentals if you want.

You can collect your earnings as soon as a rental starts. TeleRent deducts a 2% protocol fee from the rental price after any discount.

Choose whether to relist automatically after each return. Between rentals, you can pause the listing or withdraw your collectible.

## For renters

Pick an available collectible and choose how many days to rent it. Your payment covers the rental price and the funds needed for the on-chain transactions.

Your rental starts when the rental contract confirms it has received the collectible. If the rental is cancelled before it starts, you can claim the rental price back. Transaction fees may still apply.

## When a rental ends

After the rental expires, anyone can submit and fund the transaction that returns the collectible to the owner's vault. The return requires that transaction even if the listing is set to relist automatically.

Once the return completes and the rental closes, the remaining balance in the rental contract goes back to the renter.

## Fragment and Telegram

The [Fragment connector](fragment/) is designed to sign in to Fragment during an active rental. Its key is for sign-in only. Live Fragment sign-in with a TeleRent rental still needs verification.

## For developers

To build the contracts, install Acton 1.2.1 and run these commands from the repository root.

```sh
cd contracts
acton init --stdlib-only
acton build
```

Read the [protocol specification](SPEC.md) for integration and recovery details. The [CI workflow](.github/workflows/contracts.yml) shows how to run the contract and connector checks.
