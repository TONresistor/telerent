import "@acton/build"
import "@acton/emulation/network"
import "@acton/emulation/testing"
import "@acton/testing/expect"
import "@acton/testing/fuzz"
import "@acton/tlb/maybe"
import "@acton/types/transaction"
import "@wrappers/RentalLease.gen"
import "@wrappers/RentalVault.gen"
import "@contracts/shared/errors"
import "@contracts/shared/helpers"
import "@contracts/shared/messages"
import "@contracts/shared/standard-messages"
import "@contracts/shared/storage"
import "protocol-fixture"

fun sequenceRefund(money: VaultMoney, who: address): coins {
    val found = money.refunds.get(who);
    return found.isFound ? found.loadValue() : 0;
}

fun sequenceMalformedPayment(opcode: uint32, bits: int, refs: int, pattern: int): cell {
    var body = beginCell().storeUint(opcode, 32).storeUint(0, 64);
    var remaining = bits;
    while (remaining > 0) {
        val chunk = min(remaining, 128);
        body.storeUint(pattern % (1 << chunk), chunk);
        remaining -= chunk;
    }
    repeat (refs) {
        body.storeRef(createEmptyCell());
    }
    return body.endCell();
}

@test.fuzz
get fun `test malformed payment fuzz refunds maximal cells without spending existing credits`(
    bitsInput: int,
    refsInput: int,
    patternInput: int,
) {
    val f = protocolSetup();
    sequenceAbort(f, f.alice.address, 840001);
    val lease = protocolStart(f, f.bob.address, 840002);
    val bits = fuzz.bound(bitsInput, 0, 927);
    val refs = fuzz.bound(refsInput, 0, 4);
    val pattern = fuzz.bound(patternInput, 0, (1 << 128) - 1);
    val money = f.vault.vaultMoney().toCell().hash();
    val runtime = f.vault.vaultRuntime().toCell().hash();
    var index = 0;
    repeat (2) {
        val target = index == 0 ? f.vault.address : f.factory.address;
        val opcode = index == 0 ? 0x52560005 : 0x52460001;
        val before = testing.getAccountBalance(target);
        val trace = net.send(
            f.alice.address,
            createMessage({
                dest: target,
                value: grams("0.2"),
                bounce: BounceMode.NoBounce,
                body: sequenceMalformedPayment(opcode as uint32, bits, refs, pattern),
            }),
        );
        expect(trace).toHaveSuccessfulTx({ to: target });
        expect(trace).toHaveTx({ from: target, to: f.alice.address, value: fun(v: coins): bool {
                return v > grams("0.18") && v <= grams("0.2");
            } });
        val description = trace.at(0).tx.load().description.load();
        assert (description is TlbTransOrd) throw 999;
        val storage = description.storagePh.unwrapOr(null);
        val storageFee = storage != null ? storage.storageFeesCollected : (0 as coins);
        expect(testing.getAccountBalance(target) + storageFee).toEqual(before);
        expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
        expect(f.vault.vaultRuntime().toCell().hash()).toEqual(runtime);
        expect(protocolNftOwner()).toEqual(lease.address);
        index += 1;
    }
}

fun sequenceAbort(f: ProtocolFixture, renter: address, key: uint256) {
    val rent = protocolRent(f, key);
    val lease = predictedProtocolLease(f, rent, renter);
    val cursor = testing.createTraceIterationCursor(
        renter,
        createMessage({
            dest: f.vault.address,
            value: rent.request.load().quote.load().price + rentBudget(build("RentalLease")),
            bounce: BounceMode.NoBounce,
            body: rent,
        }),
    );
    cursor.executeN(1);
    cursor.close();
    testing.setNow(blockchain.now() + P_START_TIMEOUT);
    f.vault.sendRetryCycle(f.bob.address, 1, { value: TEST_PAY });
    f.vault.sendRecoverVault(f.bob.address, 2, { value: TEST_PAY });
    expect(protocolLeaseReceipt(f, lease).decision).toEqual(LeaseDecision.Aborted);
    expectProtocolLeaseDeleted(lease);
    expect(f.vault.vaultRuntime().current).toEqual(null);
    expect(protocolNftOwner()).toEqual(f.vault.address);
}

fun sequenceSettle(f: ProtocolFixture, who: address, amount: coins) {
    val trace = who == f.owner
        ? f.vault.sendWithdrawProfit(f.bob.address, 1, { value: TEST_PAY })
        : f.vault.sendClaimRefund(f.bob.address, 1, who, { value: TEST_PAY });
    if (amount == 0) {
        expect(trace).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.NothingDue });
    } else {
        expect(trace).toHaveSuccessfulTx({ to: f.vault.address });
        expect(trace).toHaveTx({ from: f.vault.address, to: who, value: amount });
        expect(trace.at(0).outMessages.size()).toEqual(2);
    }
}

@test.fuzz
get fun `test stateful mixed rental sequences preserve custody solvency and creditor isolation`(
    input: int,
) {
    val f = protocolSetup();
    sequenceAbort(f, f.alice.address, 810001);
    var active: RentalLease? = protocolStart(f, f.bob.address, 810002);
    var ownerDue: coins = PROTOCOL_OWNER_PRICE;
    var aliceDue: coins = PROTOCOL_PRICE;
    var bobDue: coins = 0;
    var sequence: uint64 = 2;
    var deposited = true;
    var modelPrice: coins = PROTOCOL_PRICE;
    var modelDuration: uint32 = PROTOCOL_DURATION;
    var modelAuto = true;
    var modelPhase = VaultPhase.Active;
    var activeDuration: uint32 = PROTOCOL_DURATION;
    var entropy = fuzz.bound(input, 0, (1 << 63) - 1);
    var step = 0;
    repeat (24) {
        entropy = (entropy * 1103515245 + 12345) % (1 << 63);
        val action = entropy % 10;
        val caller = ((entropy >> 12) & 1) == 0 ? f.alice.address : f.bob.address;
        val revision = f.vault.listingPolicy().revision;
        val phase = f.vault.vaultRuntime().phase;
        if (action == 0 && active == null && phase == VaultPhase.Ready) {
            active = protocolStart(f, caller, (820000 + step) as uint256);
            ownerDue += modelPrice - modelPrice / 50;
            activeDuration = modelDuration;
            modelPhase = VaultPhase.Active;
            sequence += 1;
        }
        if (action == 1 && active != null) {
            expect(
                active.sendFinishLease(caller, 1, { value: TEST_PAY }),
            ).toHaveFailedTx({
                to: active.address,
                exitCode: ProtocolErrors.NotExpired,
            });
        }
        if (action == 2 && active != null) {
            testing.setNow(active.leaseState().expiresAt);
            if (((entropy >> 16) & 1) == 0) {
                protocolFinish(f, active);
            } else {
                val returning = testing.createTraceIterationCursor(
                    caller,
                    createMessage({
                        dest: active.address,
                        value: TEST_PAY,
                        bounce: BounceMode.NoBounce,
                        body: FinishLease { queryId: 1 },
                    }),
                );
                returning.executeTill<NftTransfer>({ to: PROTOCOL_NFT });
                returning.close();
                active.sendReconcileLease(caller, 2, { value: TEST_PAY });
                expectProtocolLeaseDeleted(active);
            }
            active = null;
            modelPhase = modelAuto ? VaultPhase.Ready : VaultPhase.Paused;
        }
        if (action == 3) {
            modelAuto = ((entropy >> 20) & 1) != 0;
            f
                .vault
                .sendSetAutoRelist(
                    f.owner,
                    1,
                    revision,
                    modelAuto,
                    { value: TEST_PAY },
                );
            if (active == null) {
                if (!modelAuto && modelPhase == VaultPhase.Ready) {
                    modelPhase = VaultPhase.Paused;
                }
                if (modelAuto && modelPhase == VaultPhase.Paused) {
                    modelPhase = VaultPhase.Ready;
                }
            }
        }
        if (action == 4) {
            val days = (entropy >> 32) % 10 + 1;
            val price = ((fuzz.bound(entropy >> 8, 1, grams("2")) / days + 1) * days) as coins;
            val duration = (days * P_SECONDS_PER_DAY) as uint32;
            f
                .vault
                .sendUpdateTerms(
                    f.owner,
                    1,
                    revision,
                    (price) / ((duration) / P_SECONDS_PER_DAY),
                    (duration) / P_SECONDS_PER_DAY,
                    (duration) / P_SECONDS_PER_DAY,
                    DiscountSchedule {},
                    { value: TEST_PAY },
                );
            modelPrice = price;
            modelDuration = duration;
        }
        if (action == 5) {
            val creditor = (entropy >> 24) % 3;
            if (creditor == 0) {
                sequenceSettle(f, f.owner, ownerDue);
                ownerDue = 0;
            } else if (creditor == 1) {
                sequenceSettle(f, f.alice.address, aliceDue);
                aliceDue = 0;
            } else {
                sequenceSettle(f, f.bob.address, bobDue);
                bobDue = 0;
            }
        }
        if (action == 6 && active == null) {
            if (deposited) {
                f.vault.sendWithdrawNft(f.owner, 1, revision, { value: TEST_PAY });
                deposited = false;
                modelAuto = false;
                modelPhase = VaultPhase.AwaitingDeposit;
            } else {
                protocolMoveNft(f.owner, f.vault.address, emptyProtocolPayload());
                deposited = true;
                modelPhase = VaultPhase.Ready;
            }
        }
        if (action == 7 && active == null && phase == VaultPhase.Ready) {
            sequenceAbort(f, caller, (830000 + step) as uint256);
            if (caller == f.alice.address) {
                aliceDue += modelPrice;
            } else {
                bobDue += modelPrice;
            }
            sequence += 1;
            modelPhase = modelAuto ? VaultPhase.Ready : VaultPhase.Paused;
        }
        if (action == 8) {
            if (active != null) {
                active.sendReconcileLease(caller, 1, { value: TEST_PAY });
                f.vault.sendRetryCycle(caller, 2, { value: TEST_PAY });
            } else {
                f.vault.sendRecoverVault(caller, 1, { value: TEST_PAY });
            }
        }
        if (action == 9) {
            expect(
                f.vault.sendNftExcesses(caller, step as uint64, { value: TEST_PAY }),
            ).toHaveFailedTx({
                to: f.vault.address,
                exitCode: ProtocolErrors.Unauthorized,
            });
        }
        val money = f.vault.vaultMoney();
        expect(money.ownerDue).toEqual(ownerDue);
        expect(sequenceRefund(money, f.alice.address)).toEqual(aliceDue);
        expect(sequenceRefund(money, f.bob.address)).toEqual(bobDue);
        expect(money.totalRefunds).toEqual(aliceDue + bobDue);
        expect(money.lockedRent).toEqual(0);
        expect(
            testing.getAccountBalance(f.vault.address) >= ownerDue + aliceDue + bobDue + P_RESERVE,
        ).toBeTrue();
        expect(f.vault.vaultRuntime().sequence).toEqual(sequence);
        expect(f.vault.vaultRuntime().phase).toEqual(modelPhase);
        expect(f.vault.listingPolicy().pricePerDay * f.vault.listingPolicy().minDays).toEqual(
            modelPrice,
        );
        expect(f.vault.listingPolicy().minDays * P_SECONDS_PER_DAY).toEqual(modelDuration);
        expect(f.vault.listingPolicy().autoRelist).toEqual(modelAuto);
        if (active != null) {
            expect(protocolNftOwner()).toEqual(active.address);
            expect(active.leaseState().phase).toEqual(LeasePhase.Active);
            expect(
                active.leaseState().expiresAt - active.leaseState().startedAt,
            ).toEqual(
                activeDuration,
            );
            expect(f.vault.vaultRuntime().current!.load().lease).toEqual(active.address);
        } else {
            expect(f.vault.vaultRuntime().current).toEqual(null);
            expect(protocolNftOwner()).toEqual(deposited ? f.vault.address : f.owner);
        }
        step += 1;
    }
    if (active != null) {
        protocolFinish(f, active);
    }
    sequenceSettle(f, f.owner, ownerDue);
    sequenceSettle(f, f.alice.address, aliceDue);
    sequenceSettle(f, f.bob.address, bobDue);
    expect(
        f.vault.vaultMoney().ownerDue + f.vault.vaultMoney().totalRefunds +
            f.vault.vaultMoney().lockedRent,
    ).toEqual(0);
    if (deposited) {
        f
            .vault
            .sendWithdrawNft(
                f.owner,
                1,
                f.vault.listingPolicy().revision,
                { value: TEST_PAY },
            );
    }
    expect(protocolNftOwner()).toEqual(f.owner);
}
