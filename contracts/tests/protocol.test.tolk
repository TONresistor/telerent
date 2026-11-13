import "@stdlib/gas-payments"
import "@acton/build"
import "@acton/crypto"
import "@acton/io"
import "@acton/emulation/config"
import "@acton/emulation/network"
import "@acton/emulation/testing"
import "@acton/testing/expect"
import "@acton/testing/fuzz"
import "@acton/tlb/either"
import "@acton/tlb/maybe"
import "@acton/types/big_array"
import "@acton/types/message"
import "@acton/types/out_actions"
import "@acton/types/transaction"
import "@wrappers/ProtocolFeeRelay.gen"
import "@wrappers/RentalFactory.gen"
import "@wrappers/RentalLease.gen"
import "@wrappers/RentalVault.gen"
import "@contracts/shared/errors"
import "@contracts/shared/helpers"
import "@contracts/shared/messages"
import "@contracts/shared/standard-messages"
import "@contracts/shared/storage"
import "protocol-fixture"

struct (0x52500002) UnsupportedUpgrade {
    queryId: uint64
    newCode: cell
}

fun pendingLeaseForMutation(f: ProtocolFixture, key: uint256): RentalLease {
    val rent = protocolRent(f, key);
    val a = predictedProtocolLease(f, rent, f.alice.address);
    val cursor = testing.createTraceIterationCursor(
        f.alice.address,
        createMessage({
            dest: f.vault.address,
            value: PROTOCOL_PRICE + rentBudget(build("RentalLease")),
            bounce: BounceMode.NoBounce,
            body: rent,
        }),
    );
    cursor.executeTill<EnsureLease>({ to: a.address });
    cursor.close();
    return a;
}

fun replayMutationBounce(template: cell, sender: address, body: cell): SendResultList {
    var message = TlbMessage<RemainingBitsAndRefs, TlbInternalMessage>.fromCell(template);
    message.info.src = sender;
    message.body = TlbEitherRight { value: body as Cell<RemainingBitsAndRefs> };
    return net.send(sender, OutMessage { messageCell: message.toCell() });
}

fun mutationBounceBody(query: uint64): cell {
    return beginCell()
        .storeUint(0xffffffff, 32)
        .storeUint(0x5fcc3d14, 32)
        .storeUint(query, 64)
        .endCell();
}

fun expectPermissionDenied(caller: address, target: address, body: cell) {
    val trace = net.send(
        caller,
        createMessage({
            dest: target,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body,
        }),
    );
    expect(trace).toHaveFailedTx({ to: target, exitCode: ProtocolErrors.Unauthorized });
    expect(trace.at(0).outMessages.size()).toEqual(0);
}

get fun `test permissions owner controls reject renter and outsider while paused and active`() {
    val f = protocolSetup(false);
    f.vault.sendSetAutoRelist(f.owner, 1, 0, false);
    var phase = 0;
    repeat (2) {
        val beforePolicy = f.vault.listingPolicy().toCell().hash();
        val beforeRuntime = f.vault.vaultRuntime().toCell().hash();
        val beforeMoney = f.vault.vaultMoney().toCell().hash();
        val revision = f.vault.listingPolicy().revision;
        val commands: array<cell> = [
            SetAutoRelist {
                queryId: 1,
                revision,
                enabled: true,
            }.toCell(),
            PublishListing {
                queryId: 1,
                revision,
            }.toCell(),
            UpdateTerms {
                queryId: 1,
                revision,
                pricePerDay: 1,
                minDays: 1,
                maxDays: 1,
                discounts: {},
            }.toCell(),
            SetListing {
                queryId: 1,
                revision,
                pricePerDay: 1,
                minDays: 1,
                maxDays: 1,
                discounts: {},
                autoRelist: true,
                listed: null,
            }.toCell(),
            WithdrawNft {
                queryId: 1,
                revision,
            }.toCell(),
        ];
        var role = 0;
        repeat (2) {
            val caller = role == 0 ? f.alice.address : f.bob.address;
            var command = 0;
            repeat (5) {
                expectPermissionDenied(caller, f.vault.address, commands.get(command));
                command += 1;
            }
            role += 1;
        }
        expect(f.vault.listingPolicy().toCell().hash()).toEqual(beforePolicy);
        expect(f.vault.vaultRuntime().toCell().hash()).toEqual(beforeRuntime);
        expect(f.vault.vaultMoney().toCell().hash()).toEqual(beforeMoney);
        if (phase == 0) {
            expect(protocolNftOwner()).toEqual(f.vault.address);
            expect(f.vault.sendPublishListing(f.owner, 2, revision)).toHaveSuccessfulTx({ to: f
                    .vault
                    .address });
            protocolStart(f, f.alice.address, 6301);
        } else {
            val a = RentalLease.fromAddress(f.vault.vaultRuntime().current!.load().lease);
            expect(protocolNftOwner()).toEqual(a.address);
            expect(
                f.vault.sendWithdrawNft(f.owner, 3, revision, { value: TEST_PAY }),
            ).toHaveFailedTx({
                to: f.vault.address,
                exitCode: ProtocolErrors.InvalidState,
            });
            protocolFinish(f, a);
            f.vault.sendWithdrawNft(f.owner, 4, revision, { value: TEST_PAY });
            expect(protocolNftOwner()).toEqual(f.owner);
        }
        phase += 1;
    }
}

get fun `test permissions every internal callback rejects owner renter and unrelated sender`() {
    val f = protocolSetup();
    val a = protocolStart(f, f.alice.address, 6311);
    val id = a.leaseIdentity();
    val identityHash = id.toCell().hash();
    val key = vaultId(f.vault.vaultIdentity());
    val factoryRecord = f.factory.vaultRecord(key)!.toCell().hash();
    val runtime = f.vault.vaultRuntime().toCell().hash();
    val money = f.vault.vaultMoney().toCell().hash();
    val child = a.leaseState().toCell().hash();
    val vaultMessages: array<cell> = [
        EnsureVault {
            queryId: 1,
            identityHash: f.factory.vaultRecord(key)!.boot.hash(),
            recovery: true,
        }.toCell(),
        LeaseReady {
            sequence: id.sequence,
            identityHash,
        }.toCell(),
        LeaseReport {
            sequence: id.sequence,
            identityHash,
            decision: LeaseDecision.Aborted,
            startedAt: 0,
            expiresAt: 0,
            terminal: true,
        }.toCell(),
        QueryReturnReceipt {
            sequence: id.sequence,
            identityHash,
        }.toCell(),
        NftOwnershipAssigned {
            queryId: 1,
            previousOwner: f.owner,
            forwardPayload: emptyProtocolPayload(),
        }.toCell(),
        NftExcesses { queryId: 1 }.toCell(),
    ];
    val leaseMessages: array<cell> = [
        EnsureLease {
            sequence: id.sequence,
            identityHash,
            startDeadline: a.leaseState().startDeadline,
        }.toCell(),
        AbortLeaseStart {
            sequence: id.sequence,
            identityHash,
        }.toCell(),
        QueryLeaseReport {
            sequence: id.sequence,
            identityHash,
        }.toCell(),
        RestoreLease {
            sequence: id.sequence,
            identityHash,
            startDeadline: a.leaseState().startDeadline,
            decision: LeaseDecision.Activated,
            startedAt: a.leaseState().startedAt,
            expiresAt: a.leaseState().expiresAt,
            terminal: false,
        }.toCell(),
        ReportAccepted {
            sequence: id.sequence,
            identityHash,
        }.toCell(),
        ReturnConfirmed {
            sequence: id.sequence,
            identityHash,
        }.toCell(),
        NftOwnershipAssigned {
            queryId: 1,
            previousOwner: f.vault.address,
            forwardPayload: RefNftPayload {
                value: HandoffContext {
                    sequence: id.sequence,
                    identityHash,
                }.toCell(),
            },
        }.toCell(),
        NftExcesses { queryId: 1 }.toCell(),
    ];
    var role = 0;
    repeat (3) {
        val caller = role == 0 ? f.owner : (role == 1 ? f.alice.address : f.bob.address);
        expectPermissionDenied(
            caller,
            f.factory.address,
            VaultReady {
                queryId: 1,
                vaultId: key,
                identityHash: f.factory.vaultRecord(key)!.boot.hash(),
            }.toCell(),
        );
        var command = 0;
        repeat (6) {
            expectPermissionDenied(caller, f.vault.address, vaultMessages.get(command));
            command += 1;
        }
        command = 0;
        repeat (8) {
            expectPermissionDenied(caller, a.address, leaseMessages.get(command));
            command += 1;
        }
        role += 1;
    }
    expect(f.factory.vaultRecord(key)!.toCell().hash()).toEqual(factoryRecord);
    expect(f.vault.vaultRuntime().toCell().hash()).toEqual(runtime);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    expect(a.leaseState().toCell().hash()).toEqual(child);
    expect(protocolNftOwner()).toEqual(a.address);
}

get fun `test permissions public maintenance cannot interrupt active rent even one second before expiry`() {
    val f = protocolSetup();
    val a = protocolStart(f, f.alice.address, 6321);
    val state = a.leaseState();
    val money = f.vault.vaultMoney().toCell().hash();
    var boundary = 0;
    repeat (2) {
        testing.setNow(boundary == 0 ? state.startedAt : state.expiresAt - 1);
        var role = 0;
        repeat (3) {
            val caller = role == 0 ? f.owner : (role == 1 ? f.alice.address : f.bob.address);
            expect(a.sendFinishLease(caller, 1, { value: TEST_PAY })).toHaveFailedTx({
                to: a.address,
                exitCode: ProtocolErrors.NotExpired,
            });
            expect(
                a.sendReconcileLease(caller, 2, { value: TEST_PAY }),
            ).toHaveSuccessfulTx({ to: a.address });
            expect(
                f.vault.sendRetryCycle(caller, 3, { value: TEST_PAY }),
            ).toHaveSuccessfulTx({ to: f.vault.address });
            expect(
                f.vault.sendRecoverVault(caller, 4, { value: TEST_PAY }),
            ).toHaveFailedTx({
                to: f.vault.address,
                exitCode: ProtocolErrors.InvalidState,
            });
            expect(a.leaseState().phase).toEqual(LeasePhase.Active);
            expect(a.leaseState().decision).toEqual(LeaseDecision.Activated);
            expect(a.leaseState().startedAt).toEqual(state.startedAt);
            expect(a.leaseState().expiresAt).toEqual(state.expiresAt);
            expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
            expect(protocolNftOwner()).toEqual(a.address);
            role += 1;
        }
        boundary += 1;
    }
    protocolFinish(f, a);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Ready);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
}

get fun `test permissions WithdrawProfit and ClaimRefund pay rightful creditors from a third party`() {
    val f = protocolSetup();
    val outsider = testing.treasury("protocol permissions outsider");
    adversarialAbort(f, f.alice.address, 6331);
    val a = protocolStart(f, f.bob.address, 6332);
    val before = f.vault.vaultMoney().toCell().hash();
    expect(
        f.vault.sendClaimRefund(outsider.address, 1, outsider.address, { value: TEST_PAY }),
    ).toHaveFailedTx({
        to: f.vault.address,
        exitCode: ProtocolErrors.NothingDue,
    });
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(before);
    val outsiderBefore = testing.getAccountBalance(outsider.address);
    val ownerBefore = testing.getAccountBalance(f.owner);
    val paidOwner = f.vault.sendWithdrawProfit(outsider.address, 2, { value: TEST_PAY });
    expect(paidOwner).toHaveSuccessfulTx({ to: f.vault.address });
    expect(paidOwner.at(0).outMessages.size()).toEqual(2);
    expect(paidOwner).toHaveTx({ from: f.vault.address, to: f.owner, value: PROTOCOL_OWNER_PRICE });
    val ownerReceived = testing.getAccountBalance(f.owner) - ownerBefore;
    val ownerTx = paidOwner.findTransaction({ from: f.vault.address, to: f.owner })!;
    expect(ownerTx.outmsgCnt).toEqual(0);
    expect(ownerReceived + ownerTx.totalFees.grams).toEqual(PROTOCOL_OWNER_PRICE);
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
    val paidRenter = f
        .vault
        .sendClaimRefund(outsider.address, 3, f.alice.address, { value: TEST_PAY });
    expect(paidRenter).toHaveSuccessfulTx({ to: f.vault.address });
    expect(paidRenter.at(0).outMessages.size()).toEqual(2);
    expect(paidRenter).toHaveSuccessfulTx({ from: f.vault.address, to: f
            .alice
            .address, value: PROTOCOL_PRICE });
    expect(testing.getAccountBalance(outsider.address) > outsiderBefore).toBeTrue();
    expect(
        testing.getAccountBalance(outsider.address) < outsiderBefore + 2 * TEST_PAY,
    ).toBeTrue();
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
    expect(f.vault.vaultMoney().lockedRent).toEqual(0);
    expect(protocolNftOwner()).toEqual(a.address);
    expect(a.leaseState().phase).toEqual(LeasePhase.Active);
    expect(
        f.vault.sendWithdrawProfit(outsider.address, 4, { value: TEST_PAY }),
    ).toHaveFailedTx({
        to: f.vault.address,
        exitCode: ProtocolErrors.NothingDue,
    });
    protocolFinish(f, a);
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
}

get fun `test WithdrawProfit pays the fixed owner and refunds a third party exactly`() {
    val f = protocolSetup();
    adversarialAbort(f, f.alice.address, 6341);
    val lease = protocolStart(f, f.bob.address, 6342);
    val vaultBefore = testing.getAccountBalance(f.vault.address);
    val ownerBefore = testing.getAccountBalance(f.owner);
    val callerBefore = testing.getAccountBalance(f.bob.address);
    val budget = f.vault.minimumValue(0x5256000e, 0);
    val trace = f.vault.sendWithdrawProfit(f.bob.address, 1, { value: budget });
    expect(trace).toHaveSuccessfulTx<WithdrawProfit>({ to: f.vault.address });
    expect(trace.at(0).outMessages.size()).toEqual(2);
    expect(trace).toHaveTx({ from: f.vault.address, to: f.owner, value: PROTOCOL_OWNER_PRICE });
    expect(testing.getAccountBalance(f.owner) - ownerBefore + actorFees(trace, f.owner)).toEqual(
        PROTOCOL_OWNER_PRICE,
    );
    val remainder = budget - actorFees(trace, f.vault.address);
    expect(trace).toHaveTx({ from: f.vault.address, to: f.bob.address, value: remainder });
    expect(testing.getAccountBalance(f.bob.address)).toEqual(
        callerBefore + remainder - actorFees(trace, f.bob.address),
    );
    expect(testing.getAccountBalance(f.vault.address)).toEqual(vaultBefore - PROTOCOL_OWNER_PRICE);
    val money = f.vault.vaultMoney();
    expect(money.ownerDue).toEqual(0);
    expect(money.lockedRent).toEqual(0);
    expect(money.totalRefunds).toEqual(PROTOCOL_PRICE);
    expect(money.refunds.get(f.alice.address).loadValue()).toEqual(PROTOCOL_PRICE);
    expectVaultSolvent(f);
    expect(protocolNftOwner()).toEqual(lease.address);
}

get fun `test ClaimRefund rejects owner profit when no refund credit exists`() {
    val f = protocolSetup();
    val lease = protocolStart(f, f.alice.address, 6343);
    val before = f.vault.vaultMoney().toCell().hash();
    val ownerBefore = testing.getAccountBalance(f.owner);
    val trace = f
        .vault
        .sendClaimRefund(f.bob.address, 1, f.owner, { value: f.vault.minimumValue(0x5256000f, 0) });
    expect(trace).toHaveFailedTx<ClaimRefund>({
        to: f.vault.address,
        exitCode: ProtocolErrors.NothingDue,
    });
    expect(trace.findTransaction({ from: f.vault.address, to: f.owner })).toEqual(null);
    expect(testing.getAccountBalance(f.owner)).toEqual(ownerBefore);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(before);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(f.vault.vaultMoney().refunds.get(f.owner).isFound).toBeFalse();
    expect(protocolNftOwner()).toEqual(lease.address);
    expectVaultSolvent(f);
}

get fun `test WithdrawProfit with zero owner profit preserves renter refund and fails NothingDue`() {
    val f = protocolSetup();
    adversarialAbort(f, f.alice.address, 6344);
    val before = f.vault.vaultMoney().toCell().hash();
    val ownerBefore = testing.getAccountBalance(f.owner);
    val trace = f
        .vault
        .sendWithdrawProfit(f.bob.address, 1, { value: f.vault.minimumValue(0x5256000e, 0) });
    expect(trace).toHaveFailedTx<WithdrawProfit>({
        to: f.vault.address,
        exitCode: ProtocolErrors.NothingDue,
    });
    expect(trace.findTransaction({ from: f.vault.address, to: f.owner })).toEqual(null);
    expect(testing.getAccountBalance(f.owner)).toEqual(ownerBefore);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(before);
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
    expect(f.vault.vaultMoney().refunds.get(f.alice.address).loadValue()).toEqual(PROTOCOL_PRICE);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expectVaultSolvent(f);
}

get fun `test remaining mutations boot topups preserve subsequent custody and owner settlement`() {
    val f = protocolSetup(true, false, false);
    val cfg = f.factory.factoryInfo();
    val vault = RentalVault.fromStorage({
        identity: VaultIdentity {
            factory: f.factory.address,
            owner: f.owner,
            nft: PROTOCOL_NFT,
            nonce: f.create.request.load().nonce,
        }.toCell(),
        config: VaultConfig {
            protocolFeeRelay: f.feeRelay.address,
            networkId: cfg.networkId,
            version: cfg.version,
            leaseCode: cfg.leaseCode,
        }.toCell(),
        policy: f.create.request.load().policy,
    });
    expect(vault.address).toEqual(f.vault.address);
    expect(
        vault.deploy(f.bob.address, { value: TEST_PAY }),
    ).toHaveSuccessfulDeploy({ to: vault.address });
    expect(
        vault.sendAny(f.bob.address, createEmptyCell(), { value: TEST_PAY }),
    ).toHaveSuccessfulTx({ to: vault.address });
    expect(vault.vaultRuntime().phase).toEqual(VaultPhase.AwaitingDeposit);
    expect(vault.vaultMoney().lockedRent).toEqual(0);
    f.factory.sendAny(f.owner, f.create.toCell(), { value: createBudget(protocolFeeConfig()) });
    expect(f.factory.vaultRecord(vaultId(vault.vaultIdentity()))!.ready).toBeTrue();
    protocolMoveNft(f.owner, vault.address, emptyProtocolPayload());
    val predicted = predictedProtocolLease(f, protocolRent(f, 6201), f.alice.address);
    val lease = RentalLease.fromStorage({
        identity: LeaseIdentity {
            vault: vault.address,
            nft: PROTOCOL_NFT,
            sequence: 1,
            revision: vault.listingPolicy().revision,
            startDeadline: blockchain.now() + P_START_TIMEOUT,
            parties: LeaseParties {
                owner: f.owner,
                renter: f.alice.address,
            }.toCell(),
            quote: protocolRent(f, 6201).request.load().quote,
        }.toCell(),
    });
    expect(lease.address).toEqual(predicted.address);
    expect(
        lease.deploy(f.bob.address, { value: TEST_PAY }),
    ).toHaveSuccessfulDeploy({ to: lease.address });
    expect(
        lease.sendAny(f.bob.address, createEmptyCell(), { value: TEST_PAY }),
    ).toHaveSuccessfulTx({ to: lease.address });
    expect(lease.leaseState().initialized).toBeFalse();
    expect(lease.leaseState().decision).toEqual(LeaseDecision.Unknown);
    val prefundedBalance = testing.getAccountBalance(lease.address);
    val prefundedState = lease.leaseState().toCell().hash();
    prepareProtocolLease(f, protocolRent(f, 6201), f.alice.address);
    expect(testing.getAccountBalance(lease.address)).toEqual(prefundedBalance);
    expect(lease.leaseState().toCell().hash()).toEqual(prefundedState);
    val active = protocolStart(f, f.alice.address, 6201);
    expect(active.address).toEqual(lease.address);
    protocolFinish(f, active);
    expect(
        vault.sendWithdrawProfit(f.bob.address, 1, { value: TEST_PAY }),
    ).toHaveTx({
        from: vault.address,
        to: f.owner,
        value: PROTOCOL_OWNER_PRICE,
    });
    expect(vault.vaultMoney().ownerDue).toEqual(0);
    vault.sendWithdrawNft(
        f.owner,
        2,
        vault.listingPolicy().revision,
        { value: TEST_PAY },
    );
    expect(protocolNftOwner()).toEqual(f.owner);
}

get fun `test remaining mutations consumed key membership survives abort withdrawal and redeposit`() {
    val f = protocolSetup();
    adversarialAbort(f, f.alice.address, 6211);
    expect(f.vault.vaultRuntime().usedProofKeys.exists(6211)).toBeTrue();
    expect(
        f.vault.sendClaimRefund(f.bob.address, 1, f.alice.address, { value: TEST_PAY }),
    ).toHaveTx({
        from: f.vault.address,
        to: f.alice.address,
        value: PROTOCOL_PRICE,
    });
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
    f
        .vault
        .sendWithdrawNft(
            f.owner,
            2,
            f.vault.listingPolicy().revision,
            { value: TEST_PAY },
        );
    expect(protocolNftOwner()).toEqual(f.owner);
    f.vault.sendAny(f.bob.address, createEmptyCell(), { value: TEST_PAY });
    protocolMoveNft(f.owner, f.vault.address, emptyProtocolPayload());
    f.vault.sendPublishListing(f.owner, 3, f.vault.listingPolicy().revision);
    expect(f.vault.vaultRuntime().usedProofKeys.exists(6211)).toBeTrue();
    expectRejectedRentUnchanged(f, protocolRent(f, 6211).toCell());
    val a = protocolStart(f, f.bob.address, 6212);
    protocolFinish(f, a);
    expect(
        f.vault.sendWithdrawProfit(f.alice.address, 4, { value: TEST_PAY }),
    ).toHaveTx({
        from: f.vault.address,
        to: f.owner,
        value: PROTOCOL_OWNER_PRICE,
    });
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    expect(f.vault.vaultMoney().lockedRent).toEqual(0);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
    f
        .vault
        .sendWithdrawNft(
            f.owner,
            5,
            f.vault.listingPolicy().revision,
            { value: TEST_PAY },
        );
    expect(protocolNftOwner()).toEqual(f.owner);
}

get fun `test remaining mutations delayed handoff excess cannot settle a return custody probe`() {
    val f = protocolSetup();
    val rent = protocolRent(f, 6221);
    val a = predictedProtocolLease(f, rent, f.alice.address);
    val starting = testing.createTraceIterationCursor(
        f.alice.address,
        createMessage({
            dest: f.vault.address,
            value: PROTOCOL_PRICE + rentBudget(build("RentalLease")),
            bounce: BounceMode.NoBounce,
            body: rent,
        }),
    );
    val handoff = starting.executeTill<NftTransfer>({ to: PROTOCOL_NFT });
    val transfer = handoff.at(handoff.size() - 1);
    val assigned = transfer.outMessages.get(0);
    val delayedExcess = transfer.outMessages.get(1);
    starting.close();
    net.send(PROTOCOL_NFT, OutMessage { messageCell: assigned });
    expect(a.leaseState().decision).toEqual(LeaseDecision.Activated);
    testing.setNow(a.leaseState().expiresAt);
    val ending = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: a.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: FinishLease { queryId: 1 },
        }),
    );
    ending.executeTill<NftTransfer>({ to: PROTOCOL_NFT });
    ending.close();
    expect(protocolNftOwner()).toEqual(f.vault.address);
    val id = a.leaseIdentity();
    a.sendQueryLeaseReport(
        f.vault.address,
        id.sequence,
        id.toCell().hash(),
        { value: TEST_PAY },
    );
    val recovering = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: f.vault.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: RecoverVault { queryId: 2 },
        }),
    );
    val recovery = recovering.executeN(1);
    val probe = recovery.at(0).outMessages.get(0);
    recovering.close();
    expect(f.vault.vaultRuntime().probe!.load().kind).toEqual(ProbeKind.Return);
    val before = f.vault.vaultRuntime().toCell().hash();
    net.send(PROTOCOL_NFT, OutMessage { messageCell: delayedExcess });
    expect(f.vault.vaultRuntime().toCell().hash()).toEqual(before);
    expect(a.leaseState().phase).toEqual(LeasePhase.Returning);
    net.send(f.vault.address, OutMessage { messageCell: probe });
    expect(a.leaseState().phase).toEqual(LeasePhase.Closed);
    expect(a.leaseState().pendingQuery != 0).toBeTrue();
    a.sendReconcileLease(f.bob.address, 9, { value: a.minimumValue(0x524c0007) });
    expectProtocolLeaseDeleted(a);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    protocolMoveNft(f.vault.address, a.address, emptyProtocolPayload(), 0);
    f.vault.sendRecoverLease(f.bob.address, 3, 1, { value: TEST_PAY });
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expectProtocolLeaseDeleted(a);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(
        f.vault.sendWithdrawProfit(f.alice.address, 4, { value: TEST_PAY }),
    ).toHaveTx({
        from: f.vault.address,
        to: f.owner,
        value: PROTOCOL_OWNER_PRICE,
    });
    f
        .vault
        .sendWithdrawNft(
            f.owner,
            5,
            f.vault.listingPolicy().revision,
            { value: TEST_PAY },
        );
    expect(protocolNftOwner()).toEqual(f.owner);
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
}

get fun `test remaining mutations opcode only commands cannot bypass expiry or block canonical recovery`() {
    val f = protocolSetup();
    val a = protocolStart(f, f.alice.address, 6231);
    val original = a.leaseState().toCell().hash();
    val finishPrefix = beginCell().storeUint(0x524c0005, 32).endCell();
    expect(
        a.sendAny(f.bob.address, finishPrefix, { value: TEST_PAY }),
    ).toHaveFailedTx({ to: a.address, exitCode: fun(code: int32): bool {
            return code == (ProtocolErrors.NotExpired as int) ||
                code == (ProtocolErrors.UnknownMessage as int);
        } });
    expect(a.leaseState().toCell().hash()).toEqual(original);
    expect(
        a.sendAny(
            f.bob.address,
            beginCell().storeUint(0xffffffff, 32).endCell(),
            { value: TEST_PAY },
        ),
    ).toHaveFailedTx({ to: a.address, exitCode: ProtocolErrors.UnknownMessage });
    expect(protocolNftOwner()).toEqual(a.address);
    testing.setNow(a.leaseState().expiresAt);
    a.sendAny(f.bob.address, finishPrefix, { value: TEST_PAY });
    a.sendFinishLease(f.bob.address, 1, { value: TEST_PAY, bounce: true });
    a.sendReconcileLease(f.bob.address, 2, { value: TEST_PAY, bounce: true });
    expectProtocolLeaseDeleted(a);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
    expect(
        f.vault.sendWithdrawProfit(f.bob.address, 3, { value: TEST_PAY }),
    ).toHaveTx({
        from: f.vault.address,
        to: f.owner,
        value: PROTOCOL_OWNER_PRICE,
    });
    f
        .vault
        .sendWithdrawNft(
            f.owner,
            4,
            f.vault.listingPolicy().revision,
            { value: TEST_PAY },
        );
    expect(protocolNftOwner()).toEqual(f.owner);
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
}

get fun `test mutation ensure reports only durable decisions and preserves aborted initialization`() {
    val f = protocolSetup();
    val a = pendingLeaseForMutation(f, 6071);
    val id = a.leaseIdentity();
    val deadline = a.leaseState().startDeadline;
    val repeatEnsure = testing.createTraceIterationCursor(
        f.vault.address,
        createMessage({
            dest: a.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: EnsureLease {
                sequence: id.sequence,
                identityHash: id.toCell().hash(),
                startDeadline: deadline,
            },
        }),
    );
    val root = repeatEnsure.executeN(1);
    expect(root.at(0).outMessages.size()).toEqual(1);
    val ready = root.at(0).outMessages.get(0);
    repeatEnsure.close();
    net.send(a.address, OutMessage { messageCell: ready });
    val active = a.leaseState();
    val repeated = a.sendEnsureLease(
        f.vault.address,
        id.sequence,
        id.toCell().hash(),
        deadline,
        { value: TEST_PAY },
    );
    expect(repeated.at(0).outMessages.size()).toEqual(2);
    expect(repeated).toHaveTx<LeaseReport>({ from: a.address, to: f.vault.address });
    expect(a.leaseState().startedAt).toEqual(active.startedAt);
    expect(a.leaseState().expiresAt).toEqual(active.expiresAt);
    protocolFinish(f, a);
    val b = adversarialAbort(f, f.alice.address, 6072, true);
    val abortedDeadline = protocolLeaseReceipt(f, b).startDeadline;
    val bid = protocolLeaseReceipt(f, b).identity.load();
    expect(
        b.sendEnsureLease(
            f.vault.address,
            bid.sequence,
            bid.toCell().hash(),
            f.vault.cycleReceipt(bid.sequence)!.startDeadline,
            { value: TEST_PAY },
        ),
    ).toHaveSuccessfulTx({ to: b.address });
    expect(protocolLeaseReceipt(f, b).startDeadline).toEqual(abortedDeadline);
    expect(protocolLeaseReceipt(f, b).decision).toEqual(LeaseDecision.Aborted);
}

get fun `test mutation uncorrelated NFT excess cannot activate a checking child`() {
    val f = protocolSetup();
    val request = protocolRent(f, 6081);
    val a = predictedProtocolLease(f, request, f.alice.address);
    val cursor = testing.createTraceIterationCursor(
        f.alice.address,
        createMessage({
            dest: f.vault.address,
            value: PROTOCOL_PRICE + rentBudget(build("RentalLease")),
            bounce: BounceMode.NoBounce,
            body: request,
        }),
    );
    val steps = cursor.executeTill<NftOwnershipAssigned>({ to: a.address });
    val probe = steps.at(steps.size() - 1).outMessages.get(0);
    cursor.close();
    val original = a.leaseState().toCell().hash();
    a.sendNftExcesses(PROTOCOL_NFT, a.leaseState().pendingQuery ^ 1, { value: TEST_PAY });
    expect(a.leaseState().toCell().hash()).toEqual(original);
    a.sendNftExcesses(PROTOCOL_NFT, 0, { value: TEST_PAY });
    expect(a.leaseState().toCell().hash()).toEqual(original);
    expect(f.vault.vaultMoney().lockedRent).toEqual(PROTOCOL_PRICE);
    net.send(a.address, OutMessage { messageCell: probe });
    expect(a.leaseState().phase).toEqual(LeasePhase.Active);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
}

get fun `test mutation NFT delivered exactly at start deadline aborts before a custody probe`() {
    val f = protocolSetup();
    val request = protocolRent(f, 6091);
    val a = predictedProtocolLease(f, request, f.alice.address);
    val cursor = testing.createTraceIterationCursor(
        f.alice.address,
        createMessage({
            dest: f.vault.address,
            value: PROTOCOL_PRICE + rentBudget(build("RentalLease")),
            bounce: BounceMode.NoBounce,
            body: request,
        }),
    );
    val ready = cursor.executeTill<LeaseReady>({ to: f.vault.address });
    val handoff = ready.at(ready.size() - 1).outMessages.get(0);
    cursor.close();
    testing.topUp(a.address, TEST_PAY);
    testing.setNow(a.leaseState().startDeadline);
    val delivery = testing.createTraceIterationCursor(
        f.vault.address,
        OutMessage { messageCell: handoff },
    );
    delivery.executeTill<NftOwnershipAssigned>({ to: a.address });
    expect(a.leaseState().decision).toEqual(LeaseDecision.Aborted);
    expect(a.leaseState().phase).toEqual(LeasePhase.Returning);
    delivery.close();
}

get fun `test mutation closed custody retries use fresh operations and clear terminal pending state`() {
    val f = protocolSetup();
    val a = adversarialAbort(f, f.alice.address, 6101, true);
    protocolMoveNft(f.vault.address, a.address, emptyProtocolPayload(), 0);
    val first = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: a.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: ReconcileLease { queryId: 1 },
        }),
    );
    val firstRoot = first.executeN(1);
    val oldProbe = firstRoot.at(0).outMessages.get(0);
    first.close();
    val oldOperation = a.leaseState().operation;
    val second = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: a.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: ReconcileLease { queryId: 2 },
        }),
    );
    val secondRoot = second.executeN(1);
    val newProbe = secondRoot.at(0).outMessages.get(0);
    second.close();
    expect(a.leaseState().operation > oldOperation).toBeTrue();
    net.send(a.address, OutMessage { messageCell: oldProbe });
    expect(protocolNftOwner()).toEqual(a.address);
    val completing = testing.createTraceIterationCursor(
        a.address,
        OutMessage { messageCell: newProbe },
    );
    completing.executeTill<NftExcesses>({ to: a.address });
    expect(a.leaseState().phase).toEqual(LeasePhase.Closed);
    expect(a.leaseState().pendingQuery >> 56).toEqual(2);
    val transfers = completing.executeTill<NftTransfer>({ to: PROTOCOL_NFT });
    val excess = transfers.at(transfers.size() - 1).outMessages.get(1);
    completing.close();
    val completion = net.send(PROTOCOL_NFT, OutMessage { messageCell: excess });
    expect(completion.findTransaction({ from: a.address, to: f.vault.address })).toEqual(null);
    expect(completion).toHaveSuccessfulTx({ from: a.address, to: f.alice.address });
    expect(testing.getAccountBalance(a.address)).toEqual(0);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    expectProtocolLeaseDeleted(a);
    expect(protocolLeaseReceipt(f, a).decision).toEqual(LeaseDecision.Aborted);
    expect(protocolNftOwner()).toEqual(f.vault.address);
}

get fun `test mutation bounced repeat return preserves activation and reconciles historical custody`() {
    val f = protocolSetup();
    val a = protocolStart(f, f.alice.address, 6111);
    testing.setNow(a.leaseState().expiresAt);
    val ending = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: a.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: FinishLease { queryId: 1 },
        }),
    );
    ending.executeTill<NftTransfer>({ to: PROTOCOL_NFT });
    ending.close();
    val retry = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: a.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: ReconcileLease { queryId: 2 },
        }),
    );
    retry.executeN(1);
    val steps = retry.executeTill<NftTransfer>({ to: PROTOCOL_NFT });
    val bounce = steps.at(steps.size() - 1).outMessages.get(0);
    retry.close();
    net.send(PROTOCOL_NFT, OutMessage { messageCell: bounce });
    expect(protocolLeaseReceipt(f, a).decision).toEqual(LeaseDecision.Activated);
    expectProtocolLeaseDeleted(a);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
}

get fun `test mutation vault bounce guards ignore stale truncated and withdrawal responses`() {
    val f = protocolSetup(true, false);
    val recovery = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: f.vault.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: RecoverVault { queryId: 1 },
        }),
    );
    recovery.executeN(1);
    val steps = recovery.executeTill<NftTransfer>({ to: PROTOCOL_NFT });
    val bounce = steps.at(steps.size() - 1).outMessages.get(0);
    recovery.close();
    val pending = f.vault.vaultRuntime().probe!.load().queryId;
    val unknownBounce = beginCell()
        .storeUint(0xffffffff, 32)
        .storeUint(0xdeadbeef, 32)
        .storeUint(pending, 64)
        .endCell();
    expect(replayMutationBounce(bounce, PROTOCOL_NFT, unknownBounce)).toHaveSuccessfulTx({ to: f
            .vault
            .address });
    expect(f.vault.vaultRuntime().probe!.load().queryId).toEqual(pending);
    var bits = 0;
    repeat (3) {
        val short = beginCell()
            .storeUint(0xffffffff, 32)
            .storeUint(0x5fcc3d14, 32)
            .storeUint(0, bits)
            .endCell();
        expect(replayMutationBounce(bounce, PROTOCOL_NFT, short)).toHaveSuccessfulTx({ to: f
                .vault
                .address });
        expect(f.vault.vaultRuntime().probe!.load().queryId).toEqual(pending);
        bits = bits == 0 ? 1 : 63;
    }
    replayMutationBounce(bounce, f.bob.address, mutationBounceBody(pending));
    expect(f.vault.vaultRuntime().probe!.load().queryId).toEqual(pending);
    replayMutationBounce(bounce, PROTOCOL_NFT, mutationBounceBody(pending ^ 1));
    expect(f.vault.vaultRuntime().probe!.load().queryId).toEqual(pending);
    replayMutationBounce(bounce, PROTOCOL_NFT, mutationBounceBody(pending));
    expect(f.vault.vaultRuntime().probe).toEqual(null);
    protocolMoveNft(f.owner, f.vault.address, emptyProtocolPayload());
    val withdrawing = testing.createTraceIterationCursor(
        f.owner,
        createMessage({
            dest: f.vault.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: WithdrawNft {
                queryId: 2,
                revision: 0,
            },
        }),
    );
    withdrawing.executeN(1);
    withdrawing.close();
    val withdrawalQuery = f.vault.vaultRuntime().probe!.load().queryId;
    replayMutationBounce(bounce, PROTOCOL_NFT, mutationBounceBody(withdrawalQuery));
    expect(f.vault.vaultRuntime().probe!.load().queryId).toEqual(withdrawalQuery);
    f.vault.sendRecoverVault(f.bob.address, 3, { value: TEST_PAY });
    expect(protocolNftOwner()).toEqual(f.owner);
}

get fun `test mutation child ignores incomplete NFT bounces without aborting custody verification`() {
    val f = protocolSetup();
    val a = pendingLeaseForMutation(f, 6121);
    val context = RefNftPayload {
        value: HandoffContext {
            sequence: 1,
            identityHash: a.leaseIdentity().toCell().hash(),
        }.toCell(),
    };
    val notification = testing.createTraceIterationCursor(
        PROTOCOL_NFT,
        createMessage({
            dest: a.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: NftOwnershipAssigned {
                queryId: 1,
                previousOwner: f.vault.address,
                forwardPayload: context,
            },
        }),
    );
    notification.executeN(1);
    val steps = notification.executeTill<NftTransfer>({ to: PROTOCOL_NFT });
    val bounce = steps.at(steps.size() - 1).outMessages.get(0);
    notification.close();
    val pending = a.leaseState().pendingQuery;
    val unknownBounce = beginCell()
        .storeUint(0xffffffff, 32)
        .storeUint(0xdeadbeef, 32)
        .storeUint(pending, 64)
        .endCell();
    expect(
        replayMutationBounce(bounce, PROTOCOL_NFT, unknownBounce),
    ).toHaveSuccessfulTx({ to: a.address });
    expect(a.leaseState().phase).toEqual(LeasePhase.CheckingCustody);
    expect(a.leaseState().pendingQuery).toEqual(pending);
    var bits = 0;
    repeat (3) {
        val body = beginCell()
            .storeUint(0xffffffff, 32)
            .storeUint(0x5fcc3d14, 32)
            .storeUint(0, bits)
            .endCell();
        expect(
            replayMutationBounce(bounce, PROTOCOL_NFT, body),
        ).toHaveSuccessfulTx({ to: a.address });
        expect(a.leaseState().phase).toEqual(LeasePhase.CheckingCustody);
        bits = bits == 0 ? 1 : 63;
    }
}

fun assertOperationalModes(trace: SendResultList, actor: address): int {
    var count = 0;
    var i = 0;
    repeat (trace.size()) {
        val step = trace.at(i);
        if (
            (step.tx.load().accountAddr as slice).preloadUint(256) == actor.getWorkchainAndHash().1
        ) {
            val actions = step.allOutActions();
            var j = 0;
            repeat (actions.size()) {
                val action = actions.at(j);
                if (action is TlbOutActionSendMessage) {
                    val message = action.loadGenericMessage();
                    val opcode = message.loadOpcode();
                    if (action.mode == 130 || action.mode == 162) {
                        if (opcode != null && opcode == 0) {
                            expectPaymentComment(
                                action.loadMessage<RemainingBitsAndRefs>().loadBody(),
                                action.mode == 162
                                    ? "Rent closed".literalSlice()
                                    : "Rent change".literalSlice(),
                            );
                        } else {
                            expect(opcode == null || opcode == 0x524c0008).toBeTrue();
                        }
                    } else if (action.mode == 144) {
                        expect(opcode).toEqual(0x5fcc3d14);
                    } else {
                        expect(
                            action.mode == 17 ||
                                (opcode != null && opcode == 0x52460003 && action.mode == 3),
                        ).toBeTrue();
                    }
                    count += 1;
                }
                j += 1;
            }
        }
        i += 1;
    }
    return count;
}

get fun `test mutation operational sends fund exact budgets with rollback and bounce flags`() {
    val f = protocolSetup(true, false, false);
    val creation = f
        .factory
        .sendAny(f.owner, f.create.toCell(), { value: createBudget(protocolFeeConfig()) });
    expect(assertOperationalModes(creation, f.factory.address) > 0).toBeTrue();
    expect(assertOperationalModes(creation, f.vault.address) > 0).toBeTrue();
    expect(creation).toHaveTx<EnsureVault>({ to: f.vault.address, value: vaultSeedValue() });
    expect(creation).toHaveTx<VaultReady>({ to: f.factory.address, value: messageValue() });
    expect(
        f
            .factory
            .sendRetryCreateVault(
                f.bob.address,
                1,
                vaultId(f.vault.vaultIdentity()),
                { value: createBudget(protocolFeeConfig()) - 1 },
            ),
    ).toHaveFailedTx({ to: f.factory.address, exitCode: ProtocolErrors.InsufficientBudget });
    protocolMoveNft(f.owner, f.vault.address, emptyProtocolPayload());
    val request = protocolRent(f, 6001);
    val a = predictedProtocolLease(f, request, f.alice.address);
    val started = f
        .vault
        .sendAny(
            f.alice.address,
            request.toCell(),
            { value: PROTOCOL_PRICE + rentBudget(build("RentalLease")) },
        );
    expect(assertOperationalModes(started, f.vault.address) > 0).toBeTrue();
    expect(assertOperationalModes(started, a.address) > 0).toBeTrue();
    expect(started).toHaveTx<EnsureLease>({ to: a.address, value: leaseSeedValue() });
    expect(started).toHaveTx<LeaseReady>({ to: f.vault.address, value: messageValue() });
    expect(started).toHaveTx<LeaseReport>({ to: f.vault.address, value: messageValue() });
    val retry = f.vault.sendRetryCycle(f.bob.address, 2, { value: TEST_PAY });
    expect(retry.at(0).outMessages.size()).toEqual(2);
    expect(retry).toHaveTx<QueryLeaseReport>({ to: a.address, value: messageValue() });
    assertOperationalModes(retry, f.vault.address);
    assertOperationalModes(retry, a.address);
    testing.setNow(a.leaseState().expiresAt);
    val ended = a.sendFinishLease(f.bob.address, 3, { value: TEST_PAY });
    expect(assertOperationalModes(ended, a.address) > 0).toBeTrue();
    expect(assertOperationalModes(ended, f.vault.address) > 0).toBeTrue();
    expectProtocolLeaseDeleted(a);
}

get fun `test mutation empty topups succeed without resetting active rentals or credits`() {
    val f = protocolSetup();
    val a = protocolStart(f, f.alice.address, 6011);
    val runtime = f.vault.vaultRuntime().toCell().hash();
    val money = f.vault.vaultMoney().toCell().hash();
    val child = a.leaseState().toCell().hash();
    expect(
        f.vault.sendAny(f.bob.address, createEmptyCell(), { value: TEST_PAY }),
    ).toHaveSuccessfulTx({ to: f.vault.address });
    expect(
        a.sendAny(f.bob.address, createEmptyCell(), { value: TEST_PAY }),
    ).toHaveSuccessfulTx({ to: a.address });
    expect(f.vault.vaultRuntime().toCell().hash()).toEqual(runtime);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    expect(a.leaseState().toCell().hash()).toEqual(child);
    expect(protocolNftOwner()).toEqual(a.address);
}

get fun `test mutation every truncated known opcode prefix is rejected without state changes`() {
    val f = protocolSetup();
    val a = protocolStart(f, f.alice.address, 6151);
    val before = a.leaseState().toCell().hash();
    var length = 1;
    repeat (31) {
        val creation = beginCell().storeUint(0x52460001 >> (32 - length), length).endCell();
        val rent = beginCell().storeUint(0x52560005 >> (32 - length), length).endCell();
        val finish = beginCell().storeUint(0x524c0005 >> (32 - length), length).endCell();
        expect(f.factory.sendAny(f.bob.address, creation)).toHaveFailedTx({ to: f
                .factory
                .address, exitCode: ProtocolErrors.UnknownMessage });
        expect(f.vault.sendAny(f.bob.address, rent)).toHaveFailedTx({ to: f
                .vault
                .address, exitCode: ProtocolErrors.UnknownMessage });
        expect(
            a.sendAny(f.bob.address, finish),
        ).toHaveFailedTx({ to: a.address, exitCode: ProtocolErrors.UnknownMessage });
        length += 1;
    }
    expect(a.leaseState().toCell().hash()).toEqual(before);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(protocolNftOwner()).toEqual(a.address);
}

get fun `test mutation callers fund operational commands instead of consuming other reserves`() {
    val f = protocolSetup();
    expect(
        f.vault.sendRecoverVault(f.bob.address, 1, { value: vaultProbeBudget() - 1 }),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InsufficientBudget });
    expect(
        f.vault.sendWithdrawNft(f.owner, 2, 0, { value: withdrawBudget() - 1 }),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InsufficientBudget });
    expect(f.vault.vaultRuntime().probe).toEqual(null);
    val a = protocolStart(f, f.alice.address, 6131);
    expect(
        f.vault.sendWithdrawProfit(f.bob.address, 3, { value: accountingBudget() - 1 }),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InsufficientBudget });
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(protocolNftOwner()).toEqual(a.address);
}

get fun `test mutation duplicate NFT callbacks never restart a checking or active rental`() {
    val f = protocolSetup();
    val request = protocolRent(f, 6141);
    val a = predictedProtocolLease(f, request, f.alice.address);
    val cursor = testing.createTraceIterationCursor(
        f.alice.address,
        createMessage({
            dest: f.vault.address,
            value: PROTOCOL_PRICE + rentBudget(build("RentalLease")),
            bounce: BounceMode.NoBounce,
            body: request,
        }),
    );
    val steps = cursor.executeTill<NftOwnershipAssigned>({ to: a.address });
    val probe = steps.at(steps.size() - 1).outMessages.get(0);
    cursor.close();
    val context = RefNftPayload {
        value: HandoffContext {
            sequence: 1,
            identityHash: a.leaseIdentity().toCell().hash(),
        }.toCell(),
    };
    val checking = a.leaseState().toCell().hash();
    val repeated = a.sendNftOwnershipAssigned(
        PROTOCOL_NFT,
        1,
        f.vault.address,
        context,
        { value: TEST_PAY },
    );
    expect(repeated.at(0).outMessages.size()).toEqual(0);
    expect(a.leaseState().toCell().hash()).toEqual(checking);
    net.send(a.address, OutMessage { messageCell: probe });
    val active = a.leaseState().toCell().hash();
    testing.setNow(PROTOCOL_NOW + 1);
    val late = a.sendNftOwnershipAssigned(
        PROTOCOL_NFT,
        2,
        f.vault.address,
        context,
        { value: TEST_PAY },
    );
    expect(late.at(0).outMessages.size()).toEqual(0);
    expect(a.leaseState().toCell().hash()).toEqual(active);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
}

get fun `test mutation owner policy never changes active phase and withdrawal disables auto`() {
    val f = protocolSetup();
    val a = protocolStart(f, f.alice.address, 6021);
    f.vault.sendSetAutoRelist(f.owner, 1, 0, false);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Active);
    f.vault.sendSetAutoRelist(f.owner, 2, 1, true);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Active);
    protocolFinish(f, a);
    val cursor = testing.createTraceIterationCursor(
        f.owner,
        createMessage({
            dest: f.vault.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: WithdrawNft {
                queryId: 3,
                revision: 2,
            },
        }),
    );
    cursor.executeN(1);
    cursor.close();
    expect(f.vault.listingPolicy().autoRelist).toBeFalse();
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Withdrawing);
    expect(
        f.vault.sendRecoverVault(f.bob.address, 4, { value: TEST_PAY }),
    ).toHaveSuccessfulTx<NftTransfer>({ to: PROTOCOL_NFT });
    expect(protocolNftOwner()).toEqual(f.owner);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.AwaitingDeposit);
}

get fun `test mutation idle custody probes preserve pause and apply reenabled auto only on ACK`() {
    val f = protocolSetup();
    expect(
        f.vault.sendRecoverVault(f.bob.address, 1, { value: TEST_PAY }),
    ).toHaveSuccessfulTx<NftTransfer>({ to: PROTOCOL_NFT });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Ready);
    f.vault.sendSetAutoRelist(f.owner, 2, 0, false);
    expect(
        f.vault.sendRecoverVault(f.bob.address, 3, { value: TEST_PAY }),
    ).toHaveSuccessfulTx<NftTransfer>({ to: PROTOCOL_NFT });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    val cursor = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: f.vault.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: RecoverVault { queryId: 4 },
        }),
    );
    val root = cursor.executeN(1);
    val probe = root.at(0).outMessages.get(0);
    cursor.close();
    f.vault.sendSetAutoRelist(f.owner, 5, 1, true);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    net.send(f.vault.address, OutMessage { messageCell: probe });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Ready);
    expect(f.vault.vaultRuntime().probe).toEqual(null);
}

get fun `test mutation stale custody ACK never confirms withdrawal or pauses enabled listing`() {
    val f = protocolSetup();
    val recovering = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: f.vault.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: RecoverVault { queryId: 1 },
        }),
    );
    recovering.executeN(1);
    val steps = recovering.executeTill<NftTransfer>({ to: PROTOCOL_NFT });
    val delayedExcess = steps.at(steps.size() - 1).outMessages.get(0);
    recovering.close();
    val oldQuery = f.vault.vaultRuntime().probe!.load().queryId;
    f.vault.sendSetAutoRelist(f.owner, 2, 0, true);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Ready);
    expect(f.vault.listingPolicy().autoRelist).toBeTrue();
    val withdrawing = testing.createTraceIterationCursor(
        f.owner,
        createMessage({
            dest: f.vault.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: WithdrawNft {
                queryId: 3,
                revision: 1,
            },
        }),
    );
    withdrawing.executeN(1);
    withdrawing.close();
    val newQuery = f.vault.vaultRuntime().probe!.load().queryId;
    expect(newQuery).toNotEqual(oldQuery);
    net.send(PROTOCOL_NFT, OutMessage { messageCell: delayedExcess });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Withdrawing);
    expect(f.vault.vaultRuntime().probe!.load().queryId).toEqual(newQuery);
    f.vault.sendRecoverVault(f.bob.address, 4, { value: TEST_PAY });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.AwaitingDeposit);
    expect(protocolNftOwner()).toEqual(f.owner);
}

get fun `test mutation unknown child reports and boundary timestamps cannot acquire rent`() {
    val f = protocolSetup();
    val a = pendingLeaseForMutation(f, 6031);
    val cycle = f.vault.vaultRuntime().current!.load();
    val h = cycle.identity.hash();
    expect(
        f
            .vault
            .sendLeaseReport(
                a.address,
                1,
                h,
                LeaseDecision.Unknown,
                0,
                0,
                false,
            ),
    ).toHaveSuccessfulTx({ to: f.vault.address });
    expect(f.vault.vaultMoney().lockedRent).toEqual(PROTOCOL_PRICE);
    expect(
        f
            .vault
            .sendLeaseReport(
                a.address,
                1,
                h,
                LeaseDecision.Unknown,
                1,
                0,
                false,
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InvalidState });
    expect(
        f
            .vault
            .sendLeaseReport(
                a.address,
                1,
                h,
                LeaseDecision.Unknown,
                0,
                1,
                false,
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InvalidState });
    expect(
        f
            .vault
            .sendLeaseReport(
                a.address,
                1,
                h,
                LeaseDecision.Activated,
                0,
                PROTOCOL_DURATION,
                false,
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InvalidTerms });
    expect(
        f
            .vault
            .sendLeaseReport(
                a.address,
                1,
                h,
                LeaseDecision.Activated,
                cycle.startDeadline,
                cycle.startDeadline + PROTOCOL_DURATION,
                false,
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InvalidTerms });
    val query = f.vault.sendQueryReturnReceipt(a.address, 1, h, { value: queryValue() });
    expect(query.at(0).outMessages.size()).toEqual(1);
    expect(query).toHaveTx<QueryLeaseReport>({ to: a.address });
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    expect(f.vault.vaultRuntime().probe).toEqual(null);
}

get fun `test mutation delayed deposit notifications and ready callbacks never reopen another phase`() {
    val f = protocolSetup(true, false);
    val deposit = testing.createTraceIterationCursor(
        f.owner,
        createMessage({
            dest: PROTOCOL_NFT,
            value: grams("0.3"),
            bounce: BounceMode.NoBounce,
            body: NftTransfer {
                queryId: 1,
                newOwner: f.vault.address,
                responseDestination: f.owner,
                customPayload: null,
                forwardAmount: nftForwardValue(),
                forwardPayload: emptyProtocolPayload(),
            },
        }),
    );
    val root = deposit.executeN(1);
    val notify = root.at(0).outMessages.get(0);
    deposit.close();
    f.vault.sendRecoverVault(f.bob.address, 2, { value: TEST_PAY });
    f.vault.sendSetAutoRelist(f.owner, 3, 0, false);
    net.send(PROTOCOL_NFT, OutMessage { messageCell: notify });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    f.vault.sendPublishListing(f.owner, 4, 1);
    val a = protocolStart(f, f.alice.address, 6041);
    val before = f.vault.vaultRuntime().toCell().hash();
    net.send(PROTOCOL_NFT, OutMessage { messageCell: notify });
    val ready = f
        .vault
        .sendLeaseReady(
            a.address,
            1,
            a.leaseIdentity().toCell().hash(),
            { value: TEST_PAY },
        );
    expect(ready.at(0).outMessages.size()).toEqual(0);
    expect(f.vault.vaultRuntime().toCell().hash()).toEqual(before);
    expect(protocolNftOwner()).toEqual(a.address);
}

get fun `test mutation return notification cancels a lost in-flight custody probe before relisting`() {
    val f = protocolSetup();
    val a = protocolStart(f, f.alice.address, 6051);
    testing.setNow(a.leaseState().expiresAt);
    val ending = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: a.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: FinishLease { queryId: 1 },
        }),
    );
    val root = ending.executeN(1);
    val report = root.at(0).outMessages.get(1);
    val steps = ending.executeTill<NftTransfer>({ to: PROTOCOL_NFT });
    val notification = steps.at(steps.size() - 1).outMessages.get(0);
    ending.close();
    net.send(a.address, OutMessage { messageCell: report });
    val recovery = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: f.vault.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: RecoverVault { queryId: 2 },
        }),
    );
    recovery.executeN(1);
    recovery.close();
    expect(f.vault.vaultRuntime().probe != null).toBeTrue();
    net.send(PROTOCOL_NFT, OutMessage { messageCell: notification });
    expect(f.vault.vaultRuntime().probe).toEqual(null);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Ready);
    protocolStart(f, f.bob.address, 6052);
}

get fun `test mutation funded retry resends lost handoff but never hands off after abort`() {
    val f = protocolSetup();
    val request = protocolRent(f, 6061);
    val a = predictedProtocolLease(f, request, f.alice.address);
    val cursor = testing.createTraceIterationCursor(
        f.alice.address,
        createMessage({
            dest: f.vault.address,
            value: PROTOCOL_PRICE + rentBudget(build("RentalLease")),
            bounce: BounceMode.NoBounce,
            body: request,
        }),
    );
    cursor.executeTill<LeaseReady>({ to: f.vault.address });
    cursor.close();
    expect(f.vault.vaultRuntime().current!.load().handoffSent).toBeTrue();
    f.vault.sendRetryCycle(f.bob.address, 1, { value: TEST_PAY });
    expect(a.leaseState().phase).toEqual(LeasePhase.Active);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    protocolFinish(f, a);
    val pending = pendingLeaseForMutation(f, 6062);
    val retry = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: f.vault.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: RetryCycle { queryId: 2 },
        }),
    );
    val root = retry.executeN(1);
    expect(root.at(0).outMessages.size()).toEqual(2);
    retry.close();
    testing.setNow(pending.leaseState().startDeadline);
    val abort = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: f.vault.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: RetryCycle { queryId: 3 },
        }),
    );
    val abortRoot = abort.executeN(1);
    expect(abortRoot.at(0).outMessages.size()).toEqual(2);
    abort.close();
}

fun publicRent(request: RentRequest, validUntil: uint32): Rent {
    return {
        queryId: 1,
        validUntil,
        request: request.toCell(),
    };
}

fun expectPaymentRefund(
    from: address,
    sender: address,
    body: cell,
    value: coins,
    bounce: bool = false,
): SendResultList {
    val result = net.send(sender, createMessage({ dest: from, value, bounce, body }));
    expect(result).toHaveSuccessfulTx({ to: from });
    expect(result).toHaveTx({
        from,
        to: sender,
        bounce: false,
        value: fun(v: coins): bool {
            return v > value - grams("0.02") && v <= value;
        },
    });
    return result;
}

fun setRefundTestBalance(target: address, balance: coins) {
    var shard = testing.getShardAccount(target)!;
    var account = shard.account.load();
    assert (account is TlbAccountInfo) throw 999;
    account.storage.balance.grams = balance;
    shard.account = (account as TlbAccount).toCell();
    testing.setShardAccount(target, shard);
}

fun expectRejectedRentUnchanged(
    f: ProtocolFixture,
    body: cell,
    bounce: bool = false,
    value: coins = PROTOCOL_PRICE + grams("0.8"),
) {
    val before = testing.getAccountBalance(f.vault.address);
    val runtime = f.vault.vaultRuntime().toCell().hash();
    val money = f.vault.vaultMoney().toCell().hash();
    val policy = f.vault.listingPolicy().toCell().hash();
    val owner = protocolNftOwner();
    expectPaymentRefund(f.vault.address, f.alice.address, body, value, bounce);
    expect(testing.getAccountBalance(f.vault.address)).toEqual(before);
    expect(f.vault.vaultRuntime().toCell().hash()).toEqual(runtime);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    expect(f.vault.listingPolicy().toCell().hash()).toEqual(policy);
    expect(protocolNftOwner()).toEqual(owner);
}

get fun `test permissionless keys from independent callers work with no service authorization`() {
    val f = protocolSetup();
    expect(P_PROTOCOL_VERSION).toEqual(1);
    expect(f.factory.factoryInfo().version).toEqual(1);
    val client = crypto.generateKeyPair();
    val delegated = crypto.generateKeyPair();
    val request = protocolRent(f, client.publicKey);
    expect(
        f
            .vault
            .sendAny(
                f.bob.address,
                request.toCell(),
                { value: PROTOCOL_PRICE + rentBudget(build("RentalLease")) },
            ),
    ).toHaveSuccessfulTx<LeaseReport>({ to: f.vault.address });
    val a = predictedProtocolLease(f, request, f.bob.address);
    expect(a.leaseIdentity().parties.load().renter).toEqual(f.bob.address);
    expect(a.getPublicKey()).toEqual(client.publicKey);
    expect(protocolNftOwner()).toEqual(a.address);
    expect(
        net.sendExternal(
            net.createExternalMessage(
                a.address,
                FinishLease { queryId: 1 },
            ),
        ),
    ).toBeNotAccepted();
    protocolFinish(f, a);
    val b = protocolStart(f, f.alice.address, delegated.publicKey);
    expect(b.getPublicKey()).toEqual(delegated.publicKey);
    expect(b.address).toNotEqual(a.address);
    expect(f.vault.rentalAddress(b.leaseIdentity())).toEqual(b.address);
    expect(
        leaseDeployment(
            protocolLeaseReceipt(f, a).identity,
            build("RentalLease"),
        ).calculateAddress(),
    ).toEqual(a.address);
    protocolFinish(f, b);
    expect(f.vault.vaultMoney().ownerDue).toEqual(2 * PROTOCOL_OWNER_PRICE);
}

get fun `test rejected creation refunds malformed and legacy encodings in both bounce modes`() {
    val f = protocolSetup();
    val key = vaultId(f.vault.vaultIdentity());
    val original = f.factory.vaultRecord(key)!.toCell().hash();
    var i = 0;
    repeat (6) {
        var invalid = f.create;
        var body = beginCell().storeUint(0x52460001, 32).endCell();
        if (i % 3 == 1) {
            invalid.request = createEmptyCell() as Cell<VaultRequest>;
            body = invalid.toCell();
        }
        if (i % 3 == 2) {
            var request = f.create.request.load();
            request.policy = createEmptyCell() as Cell<ListingPolicy>;
            invalid.request = request.toCell();
            body = invalid.toCell();
        }
        val before = testing.getAccountBalance(f.factory.address);
        expectPaymentRefund(
            f.factory.address,
            f.owner,
            body,
            createBudget(protocolFeeConfig()),
            i >= 3,
        );
        expect(testing.getAccountBalance(f.factory.address)).toEqual(before);
        expect(f.factory.vaultRecord(key)!.toCell().hash()).toEqual(original);
        i += 1;
    }
    val legacy = beginCell()
        .storeUint(0x52460001, 32)
        .storeUint(1, 64)
        .storeUint(PROTOCOL_NOW + 600, 32)
        .storeRef(f.create.request.toCell())
        .storeUint(0, 256)
        .storeUint(0, 256)
        .endCell();
    expectPaymentRefund(f.factory.address, f.owner, legacy, createBudget(protocolFeeConfig()));
    expect(f.factory.vaultRecord(key)!.toCell().hash()).toEqual(original);
}

get fun `test rejected Rent refunds malformed and legacy encodings without using proof keys`() {
    val f = protocolSetup();
    val valid = protocolRent(f, 5101);
    var i = 0;
    repeat (6) {
        var invalid = valid;
        var body = beginCell().storeUint(0x52560005, 32).endCell();
        if (i % 3 == 1) {
            invalid.request = createEmptyCell() as Cell<RentRequest>;
            body = invalid.toCell();
        }
        if (i % 3 == 2) {
            var request = valid.request.load();
            request.quote = createEmptyCell() as Cell<LeaseQuote>;
            invalid.request = request.toCell();
            body = invalid.toCell();
        }
        expectRejectedRentUnchanged(f, body, i >= 3);
        i += 1;
    }
    val legacy = beginCell()
        .storeUint(0x52560005, 32)
        .storeUint(1, 64)
        .storeUint(PROTOCOL_NOW + 600, 32)
        .storeRef(valid.request.toCell())
        .storeUint(0, 256)
        .storeUint(0, 256)
        .endCell();
    expectRejectedRentUnchanged(f, legacy);
    expect(
        f
            .vault
            .sendAny(
                f.alice.address,
                valid.toCell(),
                { value: PROTOCOL_PRICE + rentBudget(build("RentalLease")) },
            ),
    ).toHaveSuccessfulTx<LeaseReport>({ to: f.vault.address });
}

get fun `test rejected payments never replenish deficient old reserves or leak existing surplus`() {
    val f = protocolSetup();
    val original = protocolRent(f, 5111);
    f.vault.sendSetAutoRelist(f.owner, 1, 0, false);
    var i = 0;
    repeat (3) {
        val balance: coins = i == 0 ? grams("0.02") : (i == 1 ? 0 : grams("10"));
        setRefundTestBalance(f.vault.address, balance);
        expectRejectedRentUnchanged(f, original.toCell());
        setRefundTestBalance(f.factory.address, balance);
        var wrong = f.create.request.load();
        wrong.version = P_PROTOCOL_VERSION + 1;
        expectPaymentRefund(
            f.factory.address,
            f.owner,
            publicCreation(wrong, PROTOCOL_NOW).toCell(),
            createBudget(protocolFeeConfig()),
        );
        expect(testing.getAccountBalance(f.factory.address)).toEqual(balance);
        i += 1;
    }
}

get fun `test rejected Rent preserves locked rent then activated owner credit`() {
    val f = protocolSetup();
    val first = protocolRent(f, 5121);
    val cursor = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: f.vault.address,
            value: PROTOCOL_PRICE + rentBudget(build("RentalLease")),
            bounce: BounceMode.NoBounce,
            body: first,
        }),
    );
    cursor.executeN(1);
    cursor.close();
    var wrong = protocolRent(f, 5122).request.load();
    wrong.networkId = -3;
    val invalid = publicRent(wrong, PROTOCOL_NOW + 600);
    expectRejectedRentUnchanged(f, invalid.toCell());
    expect(f.vault.vaultMoney().lockedRent).toEqual(PROTOCOL_PRICE);
    f.vault.sendRetryCycle(f.bob.address, 1, { value: TEST_PAY });
    expectRejectedRentUnchanged(f, invalid.toCell(), true);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(f.vault.vaultMoney().lockedRent).toEqual(0);
    expect(
        predictedProtocolLease(f, first, f.bob.address).leaseIdentity().parties.load().renter,
    ).toEqual(f.bob.address);
}

get fun `test rejected Rent preserves prior refunds and subsequent ClaimRefund`() {
    val f = protocolSetup();
    adversarialAbort(f, f.alice.address, 5131);
    var wrong = protocolRent(f, 5132).request.load();
    wrong.networkId = -3;
    val invalid = publicRent(wrong, blockchain.now() + 600);
    setRefundTestBalance(f.vault.address, grams("0.02"));
    expectRejectedRentUnchanged(f, invalid.toCell());
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
    testing.topUp(f.vault.address, PROTOCOL_PRICE + TEST_PAY);
    expect(
        f.vault.sendClaimRefund(f.bob.address, 1, f.alice.address, { value: TEST_PAY }),
    ).toHaveSuccessfulTx({ from: f.vault.address, to: f.alice.address, value: PROTOCOL_PRICE });
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
}

get fun `test valid Rent does not fund a deficit in previously recorded credits`() {
    val f = protocolSetup();
    adversarialAbort(f, f.alice.address, 5141);
    setRefundTestBalance(f.vault.address, grams("0.02"));
    val request = protocolRent(f, 5142);
    expectRejectedRentUnchanged(f, request.toCell());
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
    testing.topUp(f.vault.address, PROTOCOL_PRICE + TEST_PAY);
    expect(
        f
            .vault
            .sendAny(
                f.bob.address,
                request.toCell(),
                { value: PROTOCOL_PRICE + rentBudget(build("RentalLease")) },
            ),
    ).toHaveSuccessfulTx<LeaseReport>({ to: f.vault.address });
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
}

get fun `test first valid Rent can fund operations when old balance and liabilities are zero`() {
    val f = protocolSetup();
    setRefundTestBalance(f.vault.address, 0);
    val a = protocolStart(f, f.alice.address, 5151);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
    protocolFinish(f, a);
}

get fun `test new Rent cannot cover an unpaid owner credit deficit after a finished lease`() {
    val f = protocolSetup();
    val a = protocolStart(f, f.alice.address, 5161);
    protocolFinish(f, a);
    setRefundTestBalance(f.vault.address, grams("0.02"));
    val request = protocolRent(f, 5162);
    expectRejectedRentUnchanged(f, request.toCell());
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    testing.topUp(f.vault.address, PROTOCOL_PRICE + TEST_PAY);
    expect(
        f
            .vault
            .sendAny(
                f.bob.address,
                request.toCell(),
                { value: PROTOCOL_PRICE + rentBudget(build("RentalLease")) },
            ),
    ).toHaveSuccessfulTx<LeaseReport>({ to: f.vault.address });
    expect(f.vault.vaultMoney().ownerDue).toEqual(2 * PROTOCOL_OWNER_PRICE);
}

get fun `test rental timestamp bound accepts the last whole day and refunds the next day`() {
    val f = protocolSetup();
    val days = (0xffffffff - PROTOCOL_NOW - P_START_TIMEOUT) / P_SECONDS_PER_DAY;
    testing.setNow(0xffffffff - P_START_TIMEOUT - days * P_SECONDS_PER_DAY);
    f
        .vault
        .sendUpdateTerms(
            f.owner,
            1,
            0,
            1,
            days + 1,
            days + 1,
            {},
        );
    expectRejectedRentUnchanged(f, protocolRent(f, 5171).toCell());
    f
        .vault
        .sendUpdateTerms(
            f.owner,
            2,
            1,
            1,
            days,
            days,
            {},
        );
    val a = protocolStart(f, f.alice.address, 5171);
    expect(a.leaseState().expiresAt).toEqual(0xffffffff - P_START_TIMEOUT);
    expect(f.vault.vaultMoney().ownerDue).toEqual(ownerProceeds(days));
}

@test.fuzz(16)
get fun `test fuzz rejected payment preserves every preexisting balance`(
    balanceInput: int,
    valueInput: int,
) {
    val f = protocolSetup();
    val balance = fuzz.bound(balanceInput, 0, grams("20")) as coins;
    val value = fuzz.bound(valueInput, grams("0.05"), grams("3")) as coins;
    setRefundTestBalance(f.vault.address, balance);
    expectRejectedRentUnchanged(f, beginCell().storeUint(0x52560005, 32).endCell(), false, value);
    setRefundTestBalance(f.factory.address, balance);
    expectPaymentRefund(
        f.factory.address,
        f.owner,
        beginCell().storeUint(0x52460001, 32).endCell(),
        value,
        true,
    );
    expect(testing.getAccountBalance(f.factory.address)).toEqual(balance);
}

fun adversarialAbort(
    f: ProtocolFixture,
    renter: address,
    proofKey: uint256,
    retainClosed: bool = false,
    days: uint16 = 0,
): RentalLease {
    val msg = protocolRent(f, proofKey, days);
    val a = predictedProtocolLease(f, msg, renter);
    val cursor = testing.createTraceIterationCursor(
        renter,
        createMessage({
            dest: f.vault.address,
            value: msg.request.load().quote.load().price + rentBudget(build("RentalLease")),
            bounce: BounceMode.NoBounce,
            body: msg,
        }),
    );
    cursor.executeN(1);
    cursor.close();
    testing.setNow(blockchain.now() + P_START_TIMEOUT);
    if (retainClosed) {
        val retry = testing.createTraceIterationCursor(
            f.bob.address,
            createMessage({
                dest: f.vault.address,
                value: TEST_PAY,
                bounce: BounceMode.NoBounce,
                body: RetryCycle { queryId: 1 },
            }),
        );
        var confirmation: cell? = null;
        while (confirmation == null) {
            val step = retry.executeN(1);
            expect(step.size()).toEqual(1);
            var i = 0;
            repeat (step.at(0).outMessages.size()) {
                val message = step.at(0).outMessages.get(i);
                val opcode = TlbMessageRelaxedGeneric.fromCell(message).loadOpcode();
                if (opcode != null && opcode == 0x524c0008) {
                    confirmation = message;
                }
                i += 1;
            }
        }
        retry.close();
        failLeaseClose(f.vault.address, confirmation, a);
    } else {
        f.vault.sendRetryCycle(f.bob.address, 1, { value: TEST_PAY });
        f.vault.sendRecoverVault(f.bob.address, 2, { value: TEST_PAY });
    }
    expect(protocolLeaseReceipt(f, a).decision).toEqual(LeaseDecision.Aborted);
    if (retainClosed) {
        expect(a.leaseState().phase).toEqual(LeasePhase.Closed);
        expect(a.leaseState().pendingQuery).toEqual(0);
    } else {
        expectProtocolLeaseDeleted(a);
    }
    expect(protocolNftOwner()).toEqual(f.vault.address);
    return a;
}

get fun `test adversarial retry before timeout activates once without changing deadline`() {
    val f = protocolSetup();
    val msg = protocolRent(f, 4101);
    val a = predictedProtocolLease(f, msg, f.alice.address);
    val cursor = testing.createTraceIterationCursor(
        f.alice.address,
        createMessage({
            dest: f.vault.address,
            value: PROTOCOL_PRICE + rentBudget(build("RentalLease")),
            bounce: BounceMode.NoBounce,
            body: msg,
        }),
    );
    cursor.executeN(1);
    cursor.close();
    expect(f.vault.vaultRuntime().current!.load().handoffSent).toBeFalse();
    testing.setNow(PROTOCOL_NOW + 1);
    f.vault.sendRetryCycle(f.bob.address, 1, { value: TEST_PAY });
    expect(a.leaseState().decision).toEqual(LeaseDecision.Activated);
    expect(a.leaseState().startDeadline).toEqual(PROTOCOL_NOW + P_START_TIMEOUT);
    expect(f.vault.vaultRuntime().current!.load().handoffSent).toBeTrue();
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    f.vault.sendRetryCycle(f.bob.address, 2, { value: TEST_PAY });
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(
        f.vault.sendRecoverVault(f.bob.address, 3, { value: TEST_PAY }),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InvalidState });
    expect(f.vault.sendPublishListing(f.owner, 4, 0)).toHaveFailedTx({ to: f
            .vault
            .address, exitCode: ProtocolErrors.InvalidState });
    protocolFinish(f, a);
}

get fun `test adversarial lease ready exactly at deadline aborts without handing off NFT`() {
    val f = protocolSetup();
    val msg = protocolRent(f, 4111);
    val a = predictedProtocolLease(f, msg, f.alice.address);
    val cursor = testing.createTraceIterationCursor(
        f.alice.address,
        createMessage({
            dest: f.vault.address,
            value: PROTOCOL_PRICE + rentBudget(build("RentalLease")),
            bounce: BounceMode.NoBounce,
            body: msg,
        }),
    );
    val steps = cursor.executeTill<EnsureLease>({ to: a.address });
    val ready = steps.at(steps.size() - 1).outMessages.get(0);
    cursor.close();
    testing.setNow(PROTOCOL_NOW + P_START_TIMEOUT);
    net.send(a.address, OutMessage { messageCell: ready });
    expect(f.vault.cycleReceipt(1)!.handoffSent).toBeFalse();
    expect(f.vault.cycleReceipt(1)!.abortRequested).toBeTrue();
    expect(a.leaseState().decision).toEqual(LeaseDecision.Aborted);
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
    f.vault.sendRecoverVault(f.bob.address, 1, { value: TEST_PAY });
    expect(protocolNftOwner()).toEqual(f.vault.address);
}

get fun `test adversarial custody verification exactly at deadline returns NFT and refunds`() {
    val f = protocolSetup();
    val msg = protocolRent(f, 4121);
    val a = predictedProtocolLease(f, msg, f.alice.address);
    val cursor = testing.createTraceIterationCursor(
        f.alice.address,
        createMessage({
            dest: f.vault.address,
            value: PROTOCOL_PRICE + rentBudget(build("RentalLease")),
            bounce: BounceMode.NoBounce,
            body: msg,
        }),
    );
    val steps = cursor.executeTill<NftOwnershipAssigned>({ to: a.address });
    val probe = steps.at(steps.size() - 1).outMessages.get(0);
    cursor.close();
    expect(a.leaseState().phase).toEqual(LeasePhase.CheckingCustody);
    expect(protocolNftOwner()).toEqual(a.address);
    testing.setNow(PROTOCOL_NOW + P_START_TIMEOUT);
    setRefundTestBalance(a.address, 0);
    val arrival = net.send(a.address, OutMessage { messageCell: probe });
    expect(arrival).toHaveTx({ to: a.address, success: false, actionExitCode: 37 });
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    f.vault.sendRetryCycle(f.bob.address, 1, { value: TEST_PAY });
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(protocolLeaseReceipt(f, a).decision).toEqual(LeaseDecision.Aborted);
    expectProtocolLeaseDeleted(a);
    expect(f.vault.vaultMoney().lockedRent + f.vault.vaultMoney().ownerDue).toEqual(0);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
}

get fun `test adversarial lost return notification recovers through funded custody reconciliation`() {
    val f = protocolSetup();
    val a = protocolStart(f, f.alice.address, 4131);
    testing.setNow(a.leaseState().expiresAt);
    val cursor = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: a.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: FinishLease { queryId: 1 },
        }),
    );
    val roots = cursor.executeN(1);
    val report = roots.at(0).outMessages.get(1);
    val nftSteps = cursor.executeTill<NftTransfer>({ to: PROTOCOL_NFT });
    val nftTx = nftSteps.at(nftSteps.size() - 1);
    val excess = nftTx.outMessages.get(1);
    cursor.close();
    net.send(a.address, OutMessage { messageCell: report });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Reconciling);
    expect(f.vault.cycleReceipt(1)!.returned).toBeFalse();
    net.send(PROTOCOL_NFT, OutMessage { messageCell: excess });
    expect(a.leaseState().phase).toEqual(LeasePhase.Returning);
    expect(a.leaseState().pendingQuery).toEqual(0);
    f.vault.sendRecoverVault(f.bob.address, 2, { value: f.vault.minimumValue(0x52560007, 0) });
    expect(f.vault.cycleReceipt(1)!.returned).toBeTrue();
    expectProtocolLeaseDeleted(a);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Ready);
}

get fun `test adversarial multiple aborted renters retain segregated credits across active lease`() {
    val f = protocolSetup();
    adversarialAbort(f, f.alice.address, 4141);
    adversarialAbort(f, f.alice.address, 4142);
    adversarialAbort(f, f.bob.address, 4143);
    val a = protocolStart(f, f.alice.address, 4144);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE * 3);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(
        f.vault.sendClaimRefund(f.bob.address, 1, f.alice.address, { value: TEST_PAY }),
    ).toHaveSuccessfulTx({ from: f.vault.address, to: f.alice.address, value: PROTOCOL_PRICE * 2 });
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
    expect(f.vault.vaultMoney().refunds.get(f.bob.address).loadValue()).toEqual(PROTOCOL_PRICE);
    expect(
        f.vault.sendClaimRefund(f.bob.address, 2, f.alice.address, { value: TEST_PAY }),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.NothingDue });
    val ownerBalance = testing.getAccountBalance(f.owner);
    val ownerPayment = f.vault.sendWithdrawProfit(f.alice.address, 3, { value: TEST_PAY });
    expect(ownerPayment).toHaveTx({ from: f
            .vault
            .address, to: f.owner, value: PROTOCOL_OWNER_PRICE });
    val ownerReceived = testing.getAccountBalance(f.owner) - ownerBalance;
    val ownerTx = ownerPayment.findTransaction({ from: f.vault.address, to: f.owner })!;
    expect(ownerTx.outmsgCnt).toEqual(0);
    expect(ownerReceived + ownerTx.totalFees.grams).toEqual(PROTOCOL_OWNER_PRICE);
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
    expect(
        f.vault.sendClaimRefund(f.owner, 4, f.bob.address, { value: TEST_PAY }),
    ).toHaveSuccessfulTx({ from: f.vault.address, to: f.bob.address, value: PROTOCOL_PRICE });
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
    expect(protocolNftOwner()).toEqual(a.address);
}

@test.fuzz(16)
get fun `test adversarial fuzz policy snapshots expiry custody and payment conservation`(
    priceInput: int,
    durationInput: int,
    flags: int,
) {
    val f = protocolSetup();
    val days = fuzz.bound(durationInput, 1, 10);
    val price = ((fuzz.bound(priceInput, 1, grams("3")) / days + 1) * days) as coins;
    val duration = (days * P_SECONDS_PER_DAY) as uint32;
    f
        .vault
        .sendUpdateTerms(
            f.owner,
            1,
            0,
            price / (duration / P_SECONDS_PER_DAY),
            duration / P_SECONDS_PER_DAY,
            duration / P_SECONDS_PER_DAY,
            DiscountSchedule {},
        );
    val a = protocolStart(f, f.alice.address, 4151);
    val auto = (flags & 1) != 0;
    f.vault.sendSetAutoRelist(f.owner, 2, 1, auto);
    f
        .vault
        .sendUpdateTerms(
            f.owner,
            3,
            2,
            (price + 1) / ((duration + P_SECONDS_PER_DAY) / P_SECONDS_PER_DAY),
            (duration + P_SECONDS_PER_DAY) / P_SECONDS_PER_DAY,
            (duration + P_SECONDS_PER_DAY) / P_SECONDS_PER_DAY,
            DiscountSchedule {},
        );
    expect(a.leaseState().expiresAt - a.leaseState().startedAt).toEqual(duration);
    testing.setNow(a.leaseState().expiresAt - 1);
    expect(
        a.sendFinishLease(f.bob.address, 4, { value: TEST_PAY }),
    ).toHaveFailedTx({ to: a.address, exitCode: ProtocolErrors.NotExpired });
    expect(protocolNftOwner()).toEqual(a.address);
    protocolFinish(f, a);
    expect(f.vault.vaultRuntime().phase).toEqual(auto ? VaultPhase.Ready : VaultPhase.Paused);
    expect(f.vault.vaultMoney().ownerDue).toEqual(ownerProceeds(price));
    expect(f.vault.vaultMoney().lockedRent + f.vault.vaultMoney().totalRefunds).toEqual(0);
    val ownerBalance = testing.getAccountBalance(f.owner);
    val ownerPayment = f.vault.sendWithdrawProfit(f.bob.address, 5, { value: TEST_PAY });
    expect(ownerPayment).toHaveTx({ from: f.vault.address, to: f.owner, value: ownerProceeds(
            price,
        ) });
    val ownerReceived = testing.getAccountBalance(f.owner) - ownerBalance;
    val ownerTx = ownerPayment.findTransaction({ from: f.vault.address, to: f.owner })!;
    expect(ownerTx.outmsgCnt).toEqual(0);
    expect(ownerReceived + ownerTx.totalFees.grams).toEqual(ownerProceeds(price));
    expect(ownerReceived + ownerTx.totalFees.grams + price / 50).toEqual(
        price,
    );
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
}

get fun `test adversarial repeated reports cannot spend protected owner and refund reserves`() {
    val f = protocolSetup();
    adversarialAbort(f, f.alice.address, 4161);
    adversarialAbort(f, f.alice.address, 4162);
    adversarialAbort(f, f.bob.address, 4163);
    val a = protocolStart(f, f.alice.address, 4164);
    val protected = PROTOCOL_PRICE * 3 + PROTOCOL_OWNER_PRICE + P_RESERVE;
    var shard = testing.getShardAccount(f.vault.address)!;
    var account = shard.account.load();
    assert (account is TlbAccountInfo) throw 999;
    account.storage.balance.grams = protected;
    shard.account = (account as TlbAccount).toCell();
    testing.setShardAccount(f.vault.address, shard);
    repeat (12) {
        a.sendReconcileLease(f.bob.address, 1, { value: TEST_PAY });
        expect(testing.getAccountBalance(f.vault.address) >= protected).toBeTrue();
        expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
        expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE * 3);
        expect(f.vault.vaultMoney().lockedRent).toEqual(0);
    }
    testing.topUp(f.vault.address, grams("0.1"));
    expect(
        a.sendReconcileLease(f.bob.address, 2, { value: TEST_PAY }),
    ).toHaveSuccessfulTx<LeaseReport>({ to: f.vault.address });
    expect(
        f.vault.sendClaimRefund(f.bob.address, 3, f.alice.address, { value: TEST_PAY }),
    ).toHaveSuccessfulTx({ from: f.vault.address, to: f.alice.address, value: PROTOCOL_PRICE * 2 });
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
    expect(protocolNftOwner()).toEqual(a.address);
}

get fun `test adversarial NFT custody bounce ignores forged stale and truncated messages`() {
    val f = protocolSetup();
    val rent = protocolRent(f, 4171);
    val a = predictedProtocolLease(f, rent, f.alice.address);
    val setup = testing.createTraceIterationCursor(
        f.alice.address,
        createMessage({
            dest: f.vault.address,
            value: PROTOCOL_PRICE + rentBudget(build("RentalLease")),
            bounce: BounceMode.NoBounce,
            body: rent,
        }),
    );
    setup.executeTill<EnsureLease>({ to: a.address });
    setup.close();
    val context = RefNftPayload {
        value: HandoffContext {
            sequence: 1,
            identityHash: a.leaseIdentity().toCell().hash(),
        }.toCell(),
    };
    val notify = testing.createTraceIterationCursor(
        PROTOCOL_NFT,
        createMessage({
            dest: a.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: NftOwnershipAssigned {
                queryId: 1,
                previousOwner: f.vault.address,
                forwardPayload: context,
            },
        }),
    );
    notify.executeN(1);
    val steps = notify.executeTill<NftTransfer>({ to: PROTOCOL_NFT });
    val bounce = steps.at(steps.size() - 1).outMessages.get(0);
    notify.close();
    val pending = a.leaseState().pendingQuery;
    expect(a.leaseState().phase).toEqual(LeasePhase.CheckingCustody);
    var fake = TlbMessage<RemainingBitsAndRefs, TlbInternalMessage>.fromCell(bounce);
    fake.info.src = f.bob.address;
    net.send(f.bob.address, OutMessage { messageCell: fake.toCell() });
    expect(a.leaseState().phase).toEqual(LeasePhase.CheckingCustody);
    fake.info.src = PROTOCOL_NFT;
    fake.body = TlbEitherRight {
        value: beginCell()
            .storeUint(0xffffffff, 32)
            .storeUint(0x5fcc3d14, 32)
            .storeUint(pending ^ 1, 64)
            .endCell() as Cell<RemainingBitsAndRefs>,
    };
    net.send(PROTOCOL_NFT, OutMessage { messageCell: fake.toCell() });
    expect(a.leaseState().phase).toEqual(LeasePhase.CheckingCustody);
    fake.body = TlbEitherRight {
        value: beginCell().storeUint(0xffffffff, 32).endCell() as Cell<RemainingBitsAndRefs>,
    };
    net.send(PROTOCOL_NFT, OutMessage { messageCell: fake.toCell() });
    expect(a.leaseState().phase).toEqual(LeasePhase.CheckingCustody);
    fake.body = TlbEitherRight {
        value: beginCell()
            .storeUint(0xffffffff, 32)
            .storeUint(0x5fcc3d14, 32)
            .storeUint(pending, 64)
            .endCell() as Cell<RemainingBitsAndRefs>,
    };
    net.send(PROTOCOL_NFT, OutMessage { messageCell: fake.toCell() });
    expect(protocolLeaseReceipt(f, a).decision).toEqual(LeaseDecision.Aborted);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(
        a.sendFinishLease(f.bob.address, 2, { value: TEST_PAY }),
    ).toHaveFailedTx({ to: a.address, exitCode: ProtocolErrors.InvalidState });
    val h = protocolLeaseReceipt(f, a).identity.load().toCell().hash();
    expect(
        a.sendQueryLeaseReport(f.vault.address, 1, h ^ 1),
    ).toHaveFailedTx({ to: a.address, exitCode: ProtocolErrors.InvalidIdentity });
    expect(
        a.sendReportAccepted(f.vault.address, 1, h ^ 1),
    ).toHaveFailedTx({ to: a.address, exitCode: ProtocolErrors.InvalidIdentity });
    expect(
        a.sendQueryLeaseReport(f.vault.address, 1, h, { value: TEST_PAY }),
    ).toHaveSuccessfulTx<LeaseReport>({
        from: a.address,
        to: f.vault.address,
        body: LeaseReport {
            sequence: 1,
            identityHash: h,
            decision: LeaseDecision.Aborted,
            startedAt: 0,
            expiresAt: 0,
            terminal: true,
        }.toCell(),
    });
    f.vault.sendRecoverVault(f.bob.address, 3, { value: TEST_PAY });
    expectProtocolLeaseDeleted(a);
}

get fun `test adversarial vault custody probe rejects spoofed ACK and clears actual owner failure`() {
    val f = protocolSetup(true, false);
    val cursor = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: f.vault.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: RecoverVault { queryId: 1 },
        }),
    );
    val root = cursor.executeN(1);
    val probe = root.at(0).outMessages.get(0);
    cursor.close();
    val pending = f.vault.vaultRuntime().probe!.load().queryId;
    expect(f.vault.sendNftExcesses(f.bob.address, pending)).toHaveFailedTx({ to: f
            .vault
            .address, exitCode: ProtocolErrors.Unauthorized });
    f.vault.sendNftExcesses(PROTOCOL_NFT, pending ^ 1);
    expect(f.vault.vaultRuntime().probe!.load().queryId).toEqual(pending);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.AwaitingDeposit);
    net.send(f.vault.address, OutMessage { messageCell: probe });
    expect(f.vault.vaultRuntime().probe).toEqual(null);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.AwaitingDeposit);
    protocolMoveNft(f.owner, f.vault.address, emptyProtocolPayload());
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Ready);
}

get fun `test adversarial vault identity return context and aborted timestamps are authenticated`() {
    val f = protocolSetup();
    expect(
        f
            .vault
            .sendEnsureVault(
                f.bob.address,
                1,
                f.vault.vaultRuntime().toCell().hash(),
                true,
                { value: TEST_PAY },
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.Unauthorized });
    expect(
        f.vault.sendEnsureVault(f.factory.address, 1, 0, true, { value: TEST_PAY }),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.Unauthorized });
    val a = adversarialAbort(f, f.alice.address, 4181);
    val h = protocolLeaseReceipt(f, a).identity.load().toCell().hash();
    expect(
        f.vault.sendNftOwnershipAssigned(PROTOCOL_NFT, 1, a.address, emptyProtocolPayload()),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InvalidIdentity });
    expect(
        f
            .vault
            .sendNftOwnershipAssigned(
                PROTOCOL_NFT,
                1,
                a.address,
                RefNftPayload {
                    value: LeaseReturnContext {
                        sequence: 99,
                        identityHash: h,
                    }.toCell(),
                },
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.UnknownRecord });
    expect(
        f
            .vault
            .sendNftOwnershipAssigned(
                PROTOCOL_NFT,
                1,
                a.address,
                RefNftPayload {
                    value: LeaseReturnContext {
                        sequence: 1,
                        identityHash: h ^ 1,
                    }.toCell(),
                },
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InvalidIdentity });
    expect(
        f
            .vault
            .sendNftOwnershipAssigned(
                PROTOCOL_NFT,
                1,
                f.bob.address,
                RefNftPayload {
                    value: LeaseReturnContext {
                        sequence: 1,
                        identityHash: h,
                    }.toCell(),
                },
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InvalidIdentity });
    expect(
        f
            .vault
            .sendLeaseReport(
                a.address,
                1,
                h,
                LeaseDecision.Aborted,
                1,
                0,
                true,
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InvalidState });
    expect(
        f
            .vault
            .sendLeaseReport(
                a.address,
                1,
                h,
                LeaseDecision.Aborted,
                0,
                1,
                true,
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InvalidState });
    expect(
        f
            .vault
            .sendLeaseReport(
                a.address,
                1,
                h,
                LeaseDecision.Aborted,
                0,
                0,
                false,
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InvalidState });
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    expect(protocolNftOwner()).toEqual(f.vault.address);
}

get fun `test adversarial factory malformed unknown callbacks and missing registry entries`() {
    val f = protocolSetup();
    val key = vaultId(f.vault.vaultIdentity());
    expect(
        f.factory.sendAny(f.bob.address, beginCell().storeUint(1, 8).endCell()),
    ).toHaveFailedTx({ to: f.factory.address, exitCode: ProtocolErrors.UnknownMessage });
    expect(
        f.factory.sendAny(f.bob.address, beginCell().storeUint(0xdeadbeef, 32).endCell()),
    ).toHaveFailedTx({ to: f.factory.address, exitCode: ProtocolErrors.UnknownMessage });
    expect(
        f
            .factory
            .sendRetryCreateVault(
                f.bob.address,
                1,
                key ^ 1,
                { value: createBudget(protocolFeeConfig()) },
            ),
    ).toHaveFailedTx({ to: f.factory.address, exitCode: ProtocolErrors.UnknownRecord });
    expect(f.factory.sendVaultReady(f.vault.address, 1, key ^ 1, 0)).toHaveFailedTx({ to: f
            .factory
            .address, exitCode: ProtocolErrors.UnknownRecord });
    expect(f.factory.sendVaultReady(f.vault.address, 1, key, 0)).toHaveFailedTx({ to: f
            .factory
            .address, exitCode: ProtocolErrors.Unauthorized });
    expect(f.factory.vaultRecord(key)!.ready).toBeTrue();
}

get fun `test adversarial factory zero terms nonzero revision wrong destination and exact limits`() {
    val f = protocolSetup(true, false, false);
    var i = 0;
    repeat (4) {
        var req = f.create.request.load();
        var p = req.policy.load();
        if (i == 0) {
            p.pricePerDay = 0;
        }
        if (i == 1) {
            p.minDays = 0;
        }
        if (i == 2) {
            p.revision = 1;
        }
        if (i == 3) {
            req.factory = f.bob.address;
        }
        req.policy = p.toCell();
        expectPaymentRefund(
            f.factory.address,
            f.owner,
            publicCreation(req, PROTOCOL_NOW).toCell(),
            createBudget(protocolFeeConfig()),
        );
        expect(
            f
                .factory
                .vaultRecord(
                    vaultId(VaultIdentity {
                        factory: f.factory.address,
                        owner: f.owner,
                        nft: PROTOCOL_NFT,
                        nonce: 1,
                    }),
                ),
        ).toEqual(null);
        i += 1;
    }
    val exact = publicCreation(f.create.request.load(), PROTOCOL_NOW);
    expectPaymentRefund(
        f.factory.address,
        f.owner,
        exact.toCell(),
        createBudget(protocolFeeConfig()) - 1,
    );
    expect(
        f.factory.sendAny(f.owner, exact.toCell(), { value: createBudget(protocolFeeConfig()) }),
    ).toHaveSuccessfulDeploy({ to: f.vault.address });
    testing.setNow(PROTOCOL_NOW + 1);
    expect(
        f.factory.sendAny(f.owner, exact.toCell(), { value: createBudget(protocolFeeConfig()) }),
    ).toHaveSuccessfulTx<EnsureVault>({ to: f.vault.address });
}

get fun `test adversarial idle policy toggles manual publication revisions and separate zero terms`() {
    val f = protocolSetup();
    expect(f.vault.sendPublishListing(f.bob.address, 1, 0)).toHaveFailedTx({ to: f
            .vault
            .address, exitCode: ProtocolErrors.Unauthorized });
    f.vault.sendSetAutoRelist(f.owner, 1, 0, false);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    expect(f.vault.sendPublishListing(f.owner, 2, 0)).toHaveFailedTx({ to: f
            .vault
            .address, exitCode: ProtocolErrors.InvalidRevision });
    expect(
        f
            .vault
            .sendUpdateTerms(
                f.owner,
                2,
                0,
                1,
                1,
                1,
                DiscountSchedule {},
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InvalidRevision });
    expect(
        f.vault.sendWithdrawNft(f.owner, 2, 0, { value: TEST_PAY }),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InvalidRevision });
    expect(
        f
            .vault
            .sendUpdateTerms(
                f.owner,
                3,
                1,
                0,
                1,
                1,
                DiscountSchedule {},
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InvalidTerms });
    expect(
        f
            .vault
            .sendUpdateTerms(
                f.owner,
                3,
                1,
                1,
                0,
                0,
                DiscountSchedule {},
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InvalidTerms });
    f.vault.sendSetAutoRelist(f.owner, 4, 1, true);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Ready);
    expect(f.vault.sendPublishListing(f.owner, 5, 2)).toHaveFailedTx({ to: f
            .vault
            .address, exitCode: ProtocolErrors.InvalidState });
    expect(
        f.vault.sendClaimRefund(f.bob.address, 6, f.bob.address, { value: TEST_PAY }),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.NothingDue });
    expect(f.vault.listingPolicy().revision).toEqual(2);
    expect(protocolNftOwner()).toEqual(f.vault.address);
}

get fun `test adversarial public rent binds network vault sequence quote and fresh proof key`() {
    val f = protocolSetup();
    val original = protocolRent(f, 4001).request.load();
    var i = 0;
    repeat (10) {
        var t = original;
        var q = t.quote.load();
        if (i == 0) {
            t.networkId = -3;
        }
        if (i == 1) {
            t.vault = f.bob.address;
        }
        if (i == 3) {
            t.sequence += 1;
        }
        if (i == 4) {
            t.revision += 1;
        }
        if (i == 5) {
            q.price += 1;
        }
        if (i == 6) {
            q.duration += 1;
        }
        if (i == 7) {
            q.proofKey = 0;
        }
        if (i == 8) {
            q.price = 0;
        }
        if (i == 9) {
            q.duration = 0;
        }
        t.quote = q.toCell();
        val balanceBefore = testing.getAccountBalance(f.vault.address);
        expectPaymentRefund(
            f.vault.address,
            i == 2 ? f.owner : f.alice.address,
            publicRent(t, PROTOCOL_NOW).toCell(),
            PROTOCOL_PRICE + grams("0.8"),
            (i & 1) != 0,
        );
        expect(testing.getAccountBalance(f.vault.address)).toEqual(balanceBefore);
        expect(f.vault.vaultRuntime().sequence).toEqual(0);
        expect(f.vault.vaultMoney().lockedRent).toEqual(0);
        expect(protocolNftOwner()).toEqual(f.vault.address);
        i += 1;
    }
    val exact = publicRent(original, PROTOCOL_NOW);
    expect(
        f
            .vault
            .sendAny(
                f.alice.address,
                exact.toCell(),
                { value: PROTOCOL_PRICE + rentBudget(build("RentalLease")) },
            ),
    ).toHaveSuccessfulTx<LeaseReport>({ to: f.vault.address });
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
}

get fun `test adversarial child initialization identity and all vault-only callbacks`() {
    val f = protocolSetup();
    val msg = protocolRent(f, 4011);
    val cursor = testing.createTraceIterationCursor(
        f.alice.address,
        createMessage({
            dest: f.vault.address,
            value: PROTOCOL_PRICE + rentBudget(build("RentalLease")),
            bounce: BounceMode.NoBounce,
            body: msg,
        }),
    );
    cursor.executeN(1);
    cursor.close();
    val cycle = f.vault.vaultRuntime().current!.load();
    val a = RentalLease.fromStorage({ identity: cycle.identity });
    a.deploy(f.bob.address, { value: grams("0.5") });
    val h = cycle.identity.hash();
    expect(a.leaseState().initialized).toBeFalse();
    expect(a.leaseState().reportAcknowledged).toBeFalse();
    expect(
        a.sendEnsureLease(f.bob.address, 1, h, cycle.startDeadline),
    ).toHaveFailedTx({ to: a.address, exitCode: ProtocolErrors.Unauthorized });
    expect(
        a.sendEnsureLease(f.vault.address, 2, h, cycle.startDeadline),
    ).toHaveFailedTx({ to: a.address, exitCode: ProtocolErrors.InvalidIdentity });
    expect(
        a.sendEnsureLease(f.vault.address, 1, h ^ 1, cycle.startDeadline),
    ).toHaveFailedTx({ to: a.address, exitCode: ProtocolErrors.InvalidIdentity });
    expect(
        a.sendEnsureLease(f.vault.address, 1, h, 0),
    ).toHaveFailedTx({ to: a.address, exitCode: ProtocolErrors.InvalidTerms });
    a.sendEnsureLease(f.vault.address, 1, h, cycle.startDeadline, { value: TEST_PAY });
    expect(a.leaseState().initialized).toBeTrue();
    expect(
        a.sendEnsureLease(f.vault.address, 1, h, cycle.startDeadline + 1),
    ).toHaveFailedTx({ to: a.address, exitCode: ProtocolErrors.InvalidIdentity });
    expect(
        a.sendQueryLeaseReport(f.bob.address, 1, h),
    ).toHaveFailedTx({ to: a.address, exitCode: ProtocolErrors.Unauthorized });
    expect(
        a.sendReportAccepted(f.bob.address, 1, h),
    ).toHaveFailedTx({ to: a.address, exitCode: ProtocolErrors.Unauthorized });
    expect(
        a.sendReturnConfirmed(f.vault.address, 1, h),
    ).toHaveFailedTx({ to: a.address, exitCode: ProtocolErrors.InvalidState });
    expect(
        a.sendNftOwnershipAssigned(PROTOCOL_NFT, 1, f.owner, emptyProtocolPayload()),
    ).toHaveFailedTx({ to: a.address, exitCode: ProtocolErrors.Unauthorized });
    expect(
        a.sendNftOwnershipAssigned(PROTOCOL_NFT, 1, f.vault.address, emptyProtocolPayload()),
    ).toHaveFailedTx({ to: a.address, exitCode: ProtocolErrors.InvalidIdentity });
    expect(
        a.sendNftExcesses(f.bob.address, 1),
    ).toHaveFailedTx({ to: a.address, exitCode: ProtocolErrors.Unauthorized });
    expect(protocolNftOwner()).toEqual(a.address);
    expect(a.leaseState().reportAcknowledged).toBeTrue();
}

get fun `test adversarial canonical callback contents cannot rewrite activation or release early`() {
    val f = protocolSetup();
    val a = protocolStart(f, f.alice.address, 4021);
    val state = a.leaseState();
    val h = a.leaseIdentity().toCell().hash();
    expect(
        f.vault.sendLeaseReady(a.address, 99, h, { value: TEST_PAY }),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.UnknownRecord });
    expect(
        f.vault.sendLeaseReady(f.bob.address, 1, h, { value: TEST_PAY }),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.Unauthorized });
    expect(
        f.vault.sendLeaseReady(a.address, 1, h ^ 1, { value: TEST_PAY }),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.Unauthorized });
    expect(
        f
            .vault
            .sendLeaseReport(
                a.address,
                99,
                h,
                LeaseDecision.Aborted,
                0,
                0,
                true,
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.UnknownRecord });
    expect(f.vault.sendQueryReturnReceipt(a.address, 99, h)).toHaveFailedTx({ to: f
            .vault
            .address, exitCode: ProtocolErrors.UnknownRecord });
    expect(f.vault.sendQueryReturnReceipt(a.address, 1, h ^ 1)).toHaveFailedTx({ to: f
            .vault
            .address, exitCode: ProtocolErrors.Unauthorized });
    var i = 0;
    repeat (8) {
        var report = LeaseReport {
            sequence: 1,
            identityHash: h,
            decision: LeaseDecision.Activated,
            startedAt: state.startedAt,
            expiresAt: state.expiresAt,
            terminal: false,
        };
        var error = ProtocolErrors.InvalidTerms;
        if (i == 0) {
            report.identityHash ^= 1;
            error = ProtocolErrors.Unauthorized;
        }
        if (i == 1) {
            report.decision = LeaseDecision.Aborted;
            error = ProtocolErrors.ConflictingDecision;
        }
        if (i == 2) {
            report.startedAt = 0;
        }
        if (i == 3) {
            report.startedAt = state.startDeadline;
        }
        if (i == 4) {
            report.expiresAt += 1;
        }
        if (i == 5) {
            report.terminal = true;
            error = ProtocolErrors.NotExpired;
        }
        if (i == 6) {
            report.startedAt += 1;
            report.expiresAt += 1;
            error = ProtocolErrors.ConflictingDecision;
        }
        if (i == 7) {
            report.decision = LeaseDecision.Unknown;
            report.startedAt = 0;
            report.expiresAt = 0;
            report.terminal = true;
            error = ProtocolErrors.InvalidState;
        }
        expect(
            f.vault.sendAny(a.address, report.toCell(), { value: TEST_PAY }),
        ).toHaveFailedTx({ to: f.vault.address, exitCode: error });
        expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
        expect(f.vault.vaultMoney().lockedRent + f.vault.vaultMoney().totalRefunds).toEqual(0);
        expect(protocolNftOwner()).toEqual(a.address);
        i += 1;
    }
}

get fun `test review closed aborted lease recovers delayed NFT without notification`() {
    val f = protocolSetup();
    val rent = protocolRent(f, 3101);
    val a = predictedProtocolLease(f, rent, f.alice.address);
    val cursor = testing.createTraceIterationCursor(
        f.alice.address,
        createMessage({
            dest: f.vault.address,
            value: PROTOCOL_PRICE + grams("0.8"),
            bounce: BounceMode.NoBounce,
            body: rent,
        }),
    );
    val steps = cursor.executeTill<LeaseReady>({ to: f.vault.address });
    val delayedHandoff = steps.at(steps.size() - 1).outMessages.get(0);
    cursor.close();
    testing.setNow(PROTOCOL_NOW + 121);
    f.vault.sendRetryCycle(f.bob.address, 1, { value: grams("0.5") });
    f.vault.sendRecoverVault(f.bob.address, 2, { value: grams("0.5") });
    expectProtocolLeaseDeleted(a);
    testing.processSingleTraceStep(f.vault.address, OutMessage { messageCell: delayedHandoff });
    expect(protocolNftOwner()).toEqual(a.address);
    expect(
        f
            .vault
            .sendRecoverLease(
                f.bob.address,
                3,
                1,
                { value: f.vault.minimumValue(0x5256000a, 0) - 1 },
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InsufficientBudget });
    expect(protocolNftOwner()).toEqual(a.address);
    val recovery = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: f.vault.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: RecoverLease {
                queryId: 4,
                sequence: 1,
            },
        }),
    );
    val recoverySteps = recovery.executeTill<RestoreLease>({ to: a.address });
    val custodyProbe = recoverySteps.at(recoverySteps.size() - 1).outMessages.get(0);
    recovery.close();
    val pending = a.leaseState().pendingQuery;
    val id = protocolLeaseReceipt(f, a).identity.load();
    a.sendAny(
        f.vault.address,
        ReturnConfirmed {
            sequence: id.sequence,
            identityHash: id.toCell().hash(),
        }.toCell(),
        { value: messageValue() },
    );
    expect(a.leaseState().pendingQuery).toEqual(pending);
    net.send(a.address, OutMessage { messageCell: custodyProbe });
    expectProtocolLeaseDeleted(a);
    expect(protocolLeaseReceipt(f, a).decision).toEqual(LeaseDecision.Aborted);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    val b = protocolStart(f, f.bob.address, 3102);
    f.vault.sendRecoverLease(f.alice.address, 5, 1, { value: TEST_PAY });
    expect(protocolNftOwner()).toEqual(b.address);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Active);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
}

get fun `test closed activated lease recovers unnotified late deposit without relisting or payment`() {
    val f = protocolSetup(false);
    val a = protocolStart(f, f.alice.address, 3111);
    protocolFinish(f, a);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    protocolMoveNft(f.vault.address, a.address, emptyProtocolPayload(), 0);
    expect(protocolNftOwner()).toEqual(a.address);
    f.vault.sendRecoverLease(f.bob.address, 1, 1, { value: f.vault.minimumValue(0x5256000a, 0) });
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expectProtocolLeaseDeleted(a);
    expect(protocolLeaseReceipt(f, a).decision).toEqual(LeaseDecision.Activated);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    expect(f.vault.vaultRuntime().sequence).toEqual(1);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
    f.vault.sendRecoverLease(f.bob.address, 2, 1, { value: TEST_PAY });
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    f.vault.sendWithdrawNft(f.owner, 3, 0, { value: grams("0.5") });
    expect(protocolNftOwner()).toEqual(f.owner);
}

get fun `test withdrawal before confirmed deposit is rejected without changing policy`() {
    val f = protocolSetup(true, false);
    expect(
        f.vault.sendWithdrawNft(f.owner, 1, 0, { value: grams("0.5") }),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InvalidState });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.AwaitingDeposit);
    expect(f.vault.listingPolicy().revision).toEqual(0);
    expect(f.vault.listingPolicy().autoRelist).toBeTrue();
    expect(protocolNftOwner()).toEqual(f.owner);
    protocolMoveNft(f.owner, f.vault.address, emptyProtocolPayload(), 0);
    expect(
        f.vault.sendWithdrawNft(f.owner, 2, 0, { value: grams("0.5") }),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InvalidState });
    expect(protocolNftOwner()).toEqual(f.vault.address);
    f.vault.sendRecoverVault(f.bob.address, 3, { value: grams("0.5") });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Ready);
    f.vault.sendWithdrawNft(f.owner, 4, 0, { value: grams("0.5") });
    expect(protocolNftOwner()).toEqual(f.owner);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.AwaitingDeposit);
}

get fun `test single owner deposit supports two distinct rentals and native payment once`() {
    val f = protocolSetup(true, false);
    val nftBefore = net.runGetMethod<ProtocolNftData>(PROTOCOL_NFT, "get_nft_data");
    val initialState = testing.getAccountState(PROTOCOL_NFT)!.storage.state;
    assert (initialState is TlbAccountStateActive) throw 999;
    val codeHash = initialState.stateInit.code!.hash();
    expect(nftBefore.owner!).toEqual(f.owner);
    expect(
        protocolMoveNft(f.owner, f.vault.address, emptyProtocolPayload()),
    ).toHaveSuccessfulTx<NftOwnershipAssigned>({ to: f.vault.address });
    expect(protocolNftOwner()).toEqual(f.vault.address);
    val a = protocolStart(f, f.alice.address, 1001);
    expect(a.getPublicKey()).toEqual(1001);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(f.vault.sendWithdrawNft(f.owner, 1, 0, { value: grams("0.5") })).toHaveFailedTx({ to: f
            .vault
            .address, exitCode: ProtocolErrors.InvalidState });
    expect(
        a.sendFinishLease(f.alice.address, 1, { value: grams("0.5") }),
    ).toHaveFailedTx({ to: a.address, exitCode: ProtocolErrors.NotExpired });
    protocolFinish(f, a);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Ready);
    val b = protocolStart(f, f.bob.address, 1002);
    expect(b.address).toNotEqual(a.address);
    expect(b.getPublicKey()).toEqual(1002);
    protocolFinish(f, b);
    expect(f.vault.vaultMoney().ownerDue).toEqual(2 * PROTOCOL_OWNER_PRICE);
    val ownerBefore = testing.getAccountBalance(f.owner);
    val payment = f.vault.sendWithdrawProfit(f.bob.address, 1, { value: TEST_PAY });
    expect(payment).toHaveSuccessfulTx<WithdrawProfit>({ to: f.vault.address });
    expect(payment).toHaveTx({ from: f.vault.address, to: f.owner, value: 2 *
            PROTOCOL_OWNER_PRICE });
    val receipt = payment.findTransaction({ from: f.vault.address, to: f.owner })!;
    expect(receipt.outmsgCnt).toEqual(0);
    expect(testing.getAccountBalance(f.owner) - ownerBefore + receipt.totalFees.grams).toEqual(
        2 * PROTOCOL_OWNER_PRICE,
    );
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    expect(f.vault.vaultMoney().lockedRent).toEqual(0);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
    expect(f.vault.sendWithdrawProfit(f.owner, 1)).toHaveFailedTx({ to: f
            .vault
            .address, exitCode: ProtocolErrors.NothingDue });
    expect(
        f
            .vault
            .sendWithdrawNft(
                f.owner,
                2,
                f.vault.listingPolicy().revision,
                { value: TEST_PAY },
            ),
    ).toHaveSuccessfulTx<NftTransfer>({ to: PROTOCOL_NFT });
    expect(protocolNftOwner()).toEqual(f.owner);
    val nftAfter = net.runGetMethod<ProtocolNftData>(PROTOCOL_NFT, "get_nft_data");
    expect(nftAfter.index).toEqual(nftBefore.index);
    expect(nftAfter.collection).toEqual(nftBefore.collection);
    expect(nftAfter.content!.hash()).toEqual(nftBefore.content!.hash());
    val finalState = testing.getAccountState(PROTOCOL_NFT)!.storage.state;
    assert (finalState is TlbAccountStateActive) throw 999;
    expect(finalState.stateInit.code!.hash()).toEqual(codeHash);
}

get fun `test disable auto during lease pauses then manual rental needs no new deposit`() {
    val f = protocolSetup();
    val a = protocolStart(f, f.alice.address, 1011);
    val until = a.leaseState().expiresAt;
    f.vault.sendSetAutoRelist(f.owner, 1, 0, false);
    expect(a.leaseState().expiresAt).toEqual(until);
    protocolFinish(f, a);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    expect(f.vault.listingPolicy().autoRelist).toBeFalse();
    f.vault.sendPublishListing(f.owner, 2, 1);
    val b = protocolStart(f, f.bob.address, 1012);
    protocolFinish(f, b);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    f.vault.sendWithdrawNft(f.owner, 3, 2, { value: grams("0.5") });
    expect(protocolNftOwner()).toEqual(f.owner);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.AwaitingDeposit);
}

get fun `test latest policy and price only affect later rentals`() {
    val f = protocolSetup(false);
    val a = protocolStart(f, f.alice.address, 1021);
    f.vault.sendSetAutoRelist(f.owner, 1, 0, false);
    f
        .vault
        .sendUpdateTerms(
            f.owner,
            2,
            1,
            PROTOCOL_PRICE,
            2,
            2,
            DiscountSchedule {},
        );
    f.vault.sendSetAutoRelist(f.owner, 3, 2, true);
    expect(a.leaseIdentity().quote.load().price).toEqual(PROTOCOL_PRICE);
    expect(a.leaseState().expiresAt - a.leaseState().startedAt).toEqual(PROTOCOL_DURATION);
    protocolFinish(f, a);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Ready);
    val b = protocolStart(f, f.bob.address, 1022);
    expect(b.leaseIdentity().quote.load().price).toEqual(PROTOCOL_PRICE * 2);
    expect(b.leaseState().expiresAt - b.leaseState().startedAt).toEqual(2 * P_SECONDS_PER_DAY);
}

fun publicCreation(request: VaultRequest, validUntil: uint32): CreateVault {
    return {
        queryId: 2,
        validUntil,
        request: request.toCell(),
    };
}

get fun `test public factory derives owner from sender and refunds invalid immutable requests`() {
    val f = protocolSetup();
    val bobVault = RentalVault.fromAddress(
        f.factory.vaultAddress(f.bob.address, f.create.request.load()),
    );
    prepareProtocolAccount(bobVault.address);
    expect(bobVault.address).toNotEqual(f.vault.address);
    expect(
        f
            .factory
            .sendAny(
                f.bob.address,
                f.create.toCell(),
                { value: createBudget(protocolFeeConfig()) },
            ),
    ).toHaveSuccessfulDeploy({ to: bobVault.address });
    expect(bobVault.vaultIdentity().owner).toEqual(f.bob.address);
    expect(f.vault.vaultIdentity().owner).toEqual(f.owner);
    expect(bobVault.vaultRuntime().phase).toEqual(VaultPhase.AwaitingDeposit);
    var req = f.create.request.load();
    req.nonce = 2;
    expectPaymentRefund(
        f.factory.address,
        f.owner,
        publicCreation(req, PROTOCOL_NOW - 1).toCell(),
        createBudget(protocolFeeConfig()),
    );
    req.networkId = -3;
    expectPaymentRefund(
        f.factory.address,
        f.owner,
        publicCreation(req, PROTOCOL_NOW + 600).toCell(),
        createBudget(protocolFeeConfig()),
    );
    req.networkId = -239;
    req.version = P_PROTOCOL_VERSION + 1;
    expectPaymentRefund(
        f.factory.address,
        f.owner,
        publicCreation(req, PROTOCOL_NOW + 600).toCell(),
        createBudget(protocolFeeConfig()),
    );
    req = f.create.request.load();
    var policy = req.policy.load();
    policy.pricePerDay += 1;
    req.policy = policy.toCell();
    expectPaymentRefund(
        f.factory.address,
        f.owner,
        publicCreation(req, PROTOCOL_NOW + 600).toCell(),
        createBudget(protocolFeeConfig()),
    );
    expect(f.factory.vaultAddress(f.owner, req)).toNotEqual(f.vault.address);
}

get fun `test factory repeat and retry cannot reset a vault during an active rental`() {
    val f = protocolSetup();
    val lease = protocolStart(f, f.alice.address, 2001);
    val phaseBefore = f.vault.vaultRuntime().current!.hash();
    val policyBefore = f.vault.listingPolicy().toCell().hash();
    f.factory.sendAny(f.owner, f.create.toCell(), { value: grams("0.6") });
    f
        .factory
        .sendRetryCreateVault(
            f.bob.address,
            3,
            vaultId(f.vault.vaultIdentity()),
            { value: grams("0.6") },
        );
    expect(f.vault.vaultRuntime().current!.hash()).toEqual(phaseBefore);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Active);
    expect(f.vault.listingPolicy().toCell().hash()).toEqual(policyBefore);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(protocolNftOwner()).toEqual(lease.address);
}

get fun `test deployment ACK loss is recovered without a second vault`() {
    val f = protocolSetup(true, false, false);
    val cursor = testing.createTraceIterationCursor(
        f.owner,
        createMessage({ dest: f
                .factory
                .address, value: grams("0.6"), bounce: BounceMode.NoBounce, body: f.create }),
    );
    cursor.executeTill<EnsureVault>({ to: f.vault.address });
    cursor.close();
    val key = vaultId(f.vault.vaultIdentity());
    expect(f.factory.vaultRecord(key)!.ready).toBeFalse();
    f.factory.sendRetryCreateVault(f.bob.address, 2, key, { value: grams("0.6") });
    expect(f.factory.vaultRecord(key)!.ready).toBeTrue();
    expect(f.vault.vaultRuntime().sequence).toEqual(0);
}

get fun `test third party exact predeployment cannot change vault owner or factory registration`() {
    val f = protocolSetup(true, false, false);
    val request = f.create.request.load();
    val cfg = f.factory.factoryInfo();
    val vault = RentalVault.fromStorage({
        identity: VaultIdentity {
            factory: f.factory.address,
            owner: f.owner,
            nft: PROTOCOL_NFT,
            nonce: request.nonce,
        }.toCell(),
        config: VaultConfig {
            protocolFeeRelay: f.feeRelay.address,
            networkId: cfg.networkId,
            version: cfg.version,
            leaseCode: cfg.leaseCode,
        }.toCell(),
        policy: request.policy,
    });
    expect(vault.address).toEqual(f.vault.address);
    vault.deploy(f.bob.address, { value: grams("0.3") });
    f.factory.sendAny(f.owner, f.create.toCell(), { value: grams("0.6") });
    expect(vault.vaultIdentity().owner).toEqual(f.owner);
    expect(f.factory.vaultRecord(vaultId(vault.vaultIdentity()))!.ready).toBeTrue();
    expect(
        vault.sendSetAutoRelist(f.bob.address, 1, 0, false),
    ).toHaveFailedTx({ to: vault.address, exitCode: ProtocolErrors.Unauthorized });
}

get fun `test owner controls reject outsiders stale revisions and unknown upgrade messages`() {
    val f = protocolSetup();
    expect(f.vault.sendSetAutoRelist(f.alice.address, 1, 0, false)).toHaveFailedTx({ to: f
            .vault
            .address, exitCode: ProtocolErrors.Unauthorized });
    expect(
        f
            .vault
            .sendUpdateTerms(
                f.alice.address,
                1,
                0,
                1,
                1,
                1,
                DiscountSchedule {},
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.Unauthorized });
    expect(
        f.vault.sendWithdrawNft(f.alice.address, 1, 0, { value: grams("0.5") }),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.Unauthorized });
    expect(f.vault.sendSetAutoRelist(f.owner, 1, 10, false)).toHaveFailedTx({ to: f
            .vault
            .address, exitCode: ProtocolErrors.InvalidRevision });
    expect(
        f
            .vault
            .sendUpdateTerms(
                f.owner,
                1,
                0,
                0,
                0,
                0,
                DiscountSchedule {},
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InvalidTerms });
    expect(
        f
            .vault
            .sendAny(
                f.owner,
                UnsupportedUpgrade {
                    queryId: 1,
                    newCode: build("RentalFactory"),
                }.toCell(),
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.UnknownMessage });
    expect(
        net.sendExternal(
            net.createExternalMessage(
                f.vault.address,
                SetAutoRelist {
                    queryId: 1,
                    revision: 0,
                    enabled: false,
                },
            ),
        ),
    ).toBeNotAccepted();
    expect(protocolNftOwner()).toEqual(f.vault.address);
}

get fun `test pausing before reservation refunds both bounceable and nonbounceable payments`() {
    val f = protocolSetup();
    val rent = protocolRent(f, 2011);
    f.vault.sendSetAutoRelist(f.owner, 1, 0, false);
    val low = PROTOCOL_PRICE + grams("0.5");
    repeat (2) {
        val result = f
            .vault
            .sendAny(
                f.alice.address,
                rent.toCell(),
                { value: PROTOCOL_PRICE + grams("0.8"), bounce: true },
            );
        expect(result).toHaveSuccessfulTx({ from: f.vault.address, to: f.alice.address, value: fun(
                v: coins,
            ): bool {
                return v > low;
            } });
    }
    expect(
        f
            .vault
            .sendAny(
                f.alice.address,
                rent.toCell(),
                { value: PROTOCOL_PRICE + grams("0.8"), bounce: false },
            ),
    ).toHaveSuccessfulTx({ from: f.vault.address, to: f.alice.address, value: fun(v: coins): bool {
            return v > low;
        } });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    expect(f.vault.vaultMoney().lockedRent + f.vault.vaultMoney().ownerDue).toEqual(0);
}

get fun `test first candidate wins and consumed proof key cannot be reused`() {
    val f = protocolSetup();
    val bobRent = protocolRent(f, 2022);
    val a = protocolStart(f, f.alice.address, 2021);
    expect(
        f.vault.sendAny(f.bob.address, bobRent.toCell(), { value: PROTOCOL_PRICE + grams("0.8") }),
    ).toHaveSuccessfulTx({ from: f.vault.address, to: f.bob.address, value: fun(v: coins): bool {
            return v > PROTOCOL_PRICE;
        } });
    expect(f.vault.vaultRuntime().sequence).toEqual(1);
    protocolFinish(f, a);
    val reuse = protocolRent(f, 2021);
    expect(
        f.vault.sendAny(f.bob.address, reuse.toCell(), { value: PROTOCOL_PRICE + grams("0.8") }),
    ).toHaveSuccessfulTx({ from: f.vault.address, to: f.bob.address });
    expect(f.vault.vaultRuntime().sequence).toEqual(1);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
}

get fun `test callbacks require canonical factory vault lease and NFT sources`() {
    val f = protocolSetup();
    val a = protocolStart(f, f.alice.address, 2101);
    val hash = a.leaseIdentity().toCell().hash();
    expect(
        f
            .vault
            .sendLeaseReport(
                f.bob.address,
                1,
                hash,
                LeaseDecision.Aborted,
                0,
                0,
                true,
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.Unauthorized });
    expect(f.vault.sendQueryReturnReceipt(f.bob.address, 1, hash)).toHaveFailedTx({ to: f
            .vault
            .address, exitCode: ProtocolErrors.Unauthorized });
    expect(
        a.sendReturnConfirmed(f.bob.address, 1, hash),
    ).toHaveFailedTx({ to: a.address, exitCode: ProtocolErrors.Unauthorized });
    expect(
        a.sendAbortLeaseStart(f.bob.address, 1, hash),
    ).toHaveFailedTx({ to: a.address, exitCode: ProtocolErrors.Unauthorized });
    expect(
        f
            .factory
            .sendVaultReady(
                f.bob.address,
                1,
                vaultId(f.vault.vaultIdentity()),
                f.factory.vaultRecord(vaultId(f.vault.vaultIdentity()))!.boot.hash(),
            ),
    ).toHaveFailedTx({ to: f.factory.address, exitCode: ProtocolErrors.Unauthorized });
    expect(
        f.vault.sendNftOwnershipAssigned(f.bob.address, 1, f.owner, emptyProtocolPayload()),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.Unauthorized });
    expect(
        a.sendAny(
            f.owner,
            UnsupportedUpgrade {
                queryId: 1,
                newCode: build("RentalFactory"),
            }.toCell(),
        ),
    ).toHaveFailedTx({ to: a.address, exitCode: ProtocolErrors.UnknownMessage });
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(protocolNftOwner()).toEqual(a.address);
}

get fun `test stale terminal receipts cannot relist paused vault or alter a later lease`() {
    val f = protocolSetup();
    val a = protocolStart(f, f.alice.address, 2111);
    protocolFinish(f, a);
    f.vault.sendSetAutoRelist(f.owner, 1, 0, false);
    f.vault.sendRecoverLease(f.bob.address, 1, 1, { value: grams("0.5") });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    f.vault.sendPublishListing(f.owner, 1, 1);
    val b = protocolStart(f, f.bob.address, 2112);
    val currentBefore = f.vault.vaultRuntime().current!.hash();
    f.vault.sendRecoverLease(f.alice.address, 2, 1, { value: grams("0.5") });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Active);
    expect(f.vault.vaultRuntime().current!.hash()).toEqual(currentBefore);
    expect(protocolNftOwner()).toEqual(b.address);
    expect(f.vault.vaultMoney().ownerDue).toEqual(2 * PROTOCOL_OWNER_PRICE);
}

get fun `test missing initial deposit notification is recovered by custody proof`() {
    val f = protocolSetup(true, false);
    protocolMoveNft(f.owner, f.vault.address, emptyProtocolPayload(), 0);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.AwaitingDeposit);
    f.vault.sendRecoverVault(f.bob.address, 1, { value: grams("0.5") });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Ready);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    protocolStart(f, f.alice.address, 2121);
}

get fun `test withdrawal and redeposit preserve history counter and owner credit`() {
    val f = protocolSetup(false);
    val a = protocolStart(f, f.alice.address, 2131);
    protocolFinish(f, a);
    f.vault.sendWithdrawNft(f.owner, 1, 0, { value: grams("0.5") });
    expect(protocolNftOwner()).toEqual(f.owner);
    protocolMoveNft(f.owner, f.vault.address, emptyProtocolPayload());
    expect(f.vault.vaultRuntime().sequence).toEqual(1);
    expect(f.vault.cycleReceipt(1)!.returned).toBeTrue();
    val b = protocolStart(f, f.bob.address, 2132);
    expect(b.leaseIdentity().sequence).toEqual(2);
    expect(f.vault.vaultMoney().ownerDue).toEqual(2 * PROTOCOL_OWNER_PRICE);
}

get fun `test withdrawal ACK loss requires actual owner proof not a third party assertion`() {
    val f = protocolSetup(false);
    val cursor = testing.createTraceIterationCursor(
        f.owner,
        createMessage({
            dest: f.vault.address,
            value: grams("0.5"),
            bounce: BounceMode.NoBounce,
            body: WithdrawNft {
                queryId: 1,
                revision: 0,
            },
        }),
    );
    cursor.executeTill<NftTransfer>({ to: PROTOCOL_NFT });
    cursor.close();
    expect(protocolNftOwner()).toEqual(f.owner);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Withdrawing);
    val proof = f.vault.withdrawalProof();
    expect(
        net.send(
            f.bob.address,
            createMessage({ dest: proof.nft, value: proof.value, bounce: BounceMode.Only256BitsOfBody, body: proof.body }),
        ),
    ).toHaveFailedTx<NftTransfer>({ to: PROTOCOL_NFT, exitCode: 216 });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Withdrawing);
    net.send(
        f.owner,
        createMessage({ dest: proof.nft, value: proof.value, bounce: BounceMode.Only256BitsOfBody, body: proof.body }),
    );
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.AwaitingDeposit);
    expect(protocolNftOwner()).toEqual(f.owner);
}

get fun `test activation ACK lost cannot refund or abort an already active lease`() {
    val f = protocolSetup();
    val rent = protocolRent(f, 2201);
    val a = predictedProtocolLease(f, rent, f.alice.address);
    val cursor = testing.createTraceIterationCursor(
        f.alice.address,
        createMessage({ dest: f.vault.address, value: PROTOCOL_PRICE +
                grams("0.8"), bounce: BounceMode.NoBounce, body: rent }),
    );
    val steps = cursor.executeTill<NftExcesses>({ to: a.address });
    val delayedReport = steps.at(steps.size() - 1).outMessages.get(0);
    cursor.close();
    expect(a.leaseState().phase).toEqual(LeasePhase.Active);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Provisioning);
    expect(f.vault.vaultMoney().lockedRent).toEqual(PROTOCOL_PRICE);
    f.vault.sendSetAutoRelist(f.owner, 1, 0, false);
    testing.setNow(PROTOCOL_NOW + 121);
    f.vault.sendRetryCycle(f.bob.address, 1, { value: grams("0.5") });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Active);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
    expect(protocolNftOwner()).toEqual(a.address);
    testing.processSingleTraceStep(a.address, OutMessage { messageCell: delayedReport });
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    protocolFinish(f, a);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
}

get fun `test abort before child deployment refunds only after child durable decision`() {
    val f = protocolSetup();
    val rent = protocolRent(f, 2211);
    val a = predictedProtocolLease(f, rent, f.alice.address);
    val cursor = testing.createTraceIterationCursor(
        f.alice.address,
        createMessage({ dest: f.vault.address, value: PROTOCOL_PRICE +
                grams("0.8"), bounce: BounceMode.NoBounce, body: rent }),
    );
    cursor.executeTill<Rent>({ to: f.vault.address });
    cursor.close();
    expect(f.vault.vaultMoney().lockedRent).toEqual(PROTOCOL_PRICE);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
    testing.setNow(PROTOCOL_NOW + 121);
    f.vault.sendRetryCycle(f.bob.address, 1, { value: grams("0.5") });
    expect(a.leaseState().decision).toEqual(LeaseDecision.Aborted);
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
    f.vault.sendRecoverVault(f.bob.address, 2, { value: grams("0.5") });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Ready);
    expectProtocolLeaseDeleted(a);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(f.vault.sendClaimRefund(f.bob.address, 3, f.alice.address)).toHaveSuccessfulTx({ from: f
            .vault
            .address, to: f.alice.address, value: PROTOCOL_PRICE });
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
}

get fun `test aborted closed child returns a delayed original NFT handoff without reactivation`() {
    val f = protocolSetup();
    val rent = protocolRent(f, 2221);
    val a = predictedProtocolLease(f, rent, f.alice.address);
    val cursor = testing.createTraceIterationCursor(
        f.alice.address,
        createMessage({ dest: f.vault.address, value: PROTOCOL_PRICE +
                grams("0.8"), bounce: BounceMode.NoBounce, body: rent }),
    );
    val steps = cursor.executeTill<LeaseReady>({ to: f.vault.address });
    val delayedHandoff = steps.at(steps.size() - 1).outMessages.get(0);
    cursor.close();
    testing.setNow(PROTOCOL_NOW + 121);
    f.vault.sendRetryCycle(f.bob.address, 1, { value: grams("0.5") });
    f.vault.sendRecoverVault(f.bob.address, 2, { value: grams("0.5") });
    expectProtocolLeaseDeleted(a);
    net.send(f.vault.address, OutMessage { messageCell: delayedHandoff });
    expect(protocolNftOwner()).toEqual(a.address);
    expect(testing.isDeployed(a.address)).toBeFalse();
    f.vault.sendRecoverLease(f.bob.address, 3, 1, { value: f.vault.minimumValue(0x5256000a, 0) });
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expectProtocolLeaseDeleted(a);
    expect(protocolLeaseReceipt(f, a).decision).toEqual(LeaseDecision.Aborted);
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    val b = protocolStart(f, f.bob.address, 2222);
    expect(protocolNftOwner()).toEqual(b.address);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
    f.vault.sendClaimRefund(f.bob.address, 3, f.alice.address);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
}

get fun `test lost return confirmation is reconciled from receipt after next rental starts`() {
    val f = protocolSetup();
    val a = protocolStart(f, f.alice.address, 2231);
    testing.setNow(a.leaseState().expiresAt);
    val cursor = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({ dest: a.address, value: grams("0.5"), bounce: BounceMode.NoBounce, body: FinishLease {
                queryId: 1,
            } }),
    );
    cursor.executeTill<NftOwnershipAssigned>({ to: f.vault.address });
    if (!f.vault.cycleReceipt(1)!.terminal) {
        cursor.executeTill<LeaseReport>({ to: f.vault.address });
    }
    cursor.close();
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Ready);
    expect(a.leaseState().phase).toEqual(LeasePhase.Returning);
    val b = protocolStart(f, f.bob.address, 2232);
    a.sendReconcileLease(f.alice.address, 1, { value: grams("0.5") });
    expectProtocolLeaseDeleted(a);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Active);
    expect(protocolNftOwner()).toEqual(b.address);
    expect(f.vault.vaultMoney().ownerDue).toEqual(2 * PROTOCOL_OWNER_PRICE);
}

get fun `test missing NFT return notification is repaired by vault custody probe`() {
    val f = protocolSetup();
    val a = protocolStart(f, f.alice.address, 2241);
    testing.setNow(a.leaseState().expiresAt);
    val cursor = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({ dest: a.address, value: grams("0.5"), bounce: BounceMode.NoBounce, body: FinishLease {
                queryId: 1,
            } }),
    );
    val root = cursor.executeN(1);
    val terminalReport = root.at(0).outMessages.get(1);
    cursor.executeTill<NftTransfer>({ to: PROTOCOL_NFT });
    cursor.close();
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(f.vault.cycleReceipt(1)!.returned).toBeFalse();
    testing.processSingleTraceStep(a.address, OutMessage { messageCell: terminalReport });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Reconciling);
    f.vault.sendRecoverVault(f.bob.address, 1, { value: grams("0.5") });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Ready);
    expect(f.vault.cycleReceipt(1)!.returned).toBeTrue();
    expect(a.leaseState().phase).toEqual(LeasePhase.Closed);
    expect(a.leaseState().pendingQuery != 0).toBeTrue();
    a.sendReconcileLease(f.bob.address, 9, { value: a.minimumValue(0x524c0007) });
    expectProtocolLeaseDeleted(a);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
}

get fun `test failed WithdrawProfit preserves credit and protected refund liability`() {
    val f = protocolSetup();
    protocolStart(f, f.alice.address, 2301);
    var shard = testing.getShardAccount(f.vault.address)!;
    var account = shard.account.load();
    assert (account is TlbAccountInfo) throw 999;
    account.storage.balance.grams = grams("0.06");
    shard.account = (account as TlbAccount).toCell();
    testing.setShardAccount(f.vault.address, shard);
    expect(
        f.vault.sendWithdrawProfit(f.bob.address, 1, { value: grams("0.04") }),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InsufficientCoverage });
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    testing.topUp(f.vault.address, PROTOCOL_PRICE);
    expect(
        f.vault.sendWithdrawProfit(f.bob.address, 2),
    ).toHaveSuccessfulTx<WithdrawProfit>({ to: f.vault.address });
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
}

get fun `test expired underfunded and malformed public requests refund without allocation`() {
    val f = protocolSetup();
    val rent = protocolRent(f, 2311);
    expectPaymentRefund(
        f.vault.address,
        f.alice.address,
        rent.toCell(),
        PROTOCOL_PRICE + rentBudget(build("RentalLease")) - 1,
    );
    expectPaymentRefund(
        f.vault.address,
        f.alice.address,
        beginCell().storeUint(0x52560005, 32).endCell(),
        PROTOCOL_PRICE + rentBudget(build("RentalLease")),
    );
    testing.setNow(PROTOCOL_NOW + 601);
    expectPaymentRefund(
        f.vault.address,
        f.alice.address,
        rent.toCell(),
        PROTOCOL_PRICE + rentBudget(build("RentalLease")),
    );
    expect(f.vault.vaultRuntime().sequence).toEqual(0);
    expect(f.vault.vaultMoney().lockedRent).toEqual(0);
}

get fun `test timestamp bound prevents overflowing rental deadlines`() {
    val f = protocolSetup();
    f
        .vault
        .sendUpdateTerms(
            f.owner,
            1,
            0,
            (PROTOCOL_PRICE) / (P_MAX_RENTAL_DAYS),
            P_MAX_RENTAL_DAYS,
            P_MAX_RENTAL_DAYS,
            DiscountSchedule {},
        );
    val rent = protocolRent(f, 2321);
    expect(
        f.vault.sendAny(f.alice.address, rent.toCell(), { value: PROTOCOL_PRICE + grams("0.8") }),
    ).toHaveSuccessfulTx({ from: f.vault.address, to: f.alice.address });
    expect(f.vault.vaultRuntime().sequence).toEqual(0);
    expect(f.vault.vaultMoney().lockedRent).toEqual(0);
}

get fun `test failed deployment is retried with same vault identity`() {
    val f = protocolSetup(true, false, false);
    val cursor = testing.createTraceIterationCursor(
        f.owner,
        createMessage({ dest: f
                .factory
                .address, value: grams("0.6"), bounce: BounceMode.NoBounce, body: f.create }),
    );
    val roots = cursor.executeN(1);
    val deploy = roots.at(0).outMessages.get(0);
    cursor.close();
    val original = testing.getConfig();
    var expensive = original;
    var gas = expensive.getGasPrices(BASECHAIN);
    gas.other.gasPrice *= 10000;
    expensive.setGasPrices(gas, BASECHAIN);
    testing.setConfig(expensive);
    testing.processSingleTraceStep(f.factory.address, OutMessage { messageCell: deploy });
    testing.setConfig(original);
    val req = f.create.request.load();
    val key = VaultKey {
        owner: f.owner,
        nft: PROTOCOL_NFT,
        nonce: req.nonce,
    }
    .toCell()
    .hash();
    expect(f.factory.vaultRecord(key)!.ready).toBeFalse();
    f.factory.sendRetryCreateVault(f.bob.address, 2, key, { value: grams("0.6") });
    expect(f.factory.vaultRecord(key)!.ready).toBeTrue();
    expect(f.factory.vaultRecord(key)!.vault).toEqual(f.vault.address);
    expect(f.vault.vaultRuntime().sequence).toEqual(0);
}

get fun `test failed NFT return stays recoverable without a false receipt`() {
    val f = protocolSetup();
    val a = protocolStart(f, f.alice.address, 2331);
    testing.setNow(a.leaseState().expiresAt);
    val cursor = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({ dest: a.address, value: grams("0.5"), bounce: BounceMode.NoBounce, body: FinishLease {
                queryId: 1,
            } }),
    );
    val roots = cursor.executeN(1);
    val transfer = roots.at(0).outMessages.get(0);
    val report = roots.at(0).outMessages.get(1);
    cursor.close();
    testing.processSingleTraceStep(a.address, OutMessage { messageCell: report });
    val original = testing.getConfig();
    var expensive = original;
    var gas = expensive.getGasPrices(BASECHAIN);
    gas.other.gasPrice *= 10000;
    expensive.setGasPrices(gas, BASECHAIN);
    testing.setConfig(expensive);
    testing.processSingleTraceStep(a.address, OutMessage { messageCell: transfer });
    testing.setConfig(original);
    expect(protocolNftOwner()).toEqual(a.address);
    expect(a.leaseState().phase).toEqual(LeasePhase.Returning);
    expect(f.vault.cycleReceipt(1)!.returned).toBeFalse();
    a.sendReconcileLease(f.bob.address, 2, { value: grams("0.5") });
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expectProtocolLeaseDeleted(a);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Ready);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(blockchain.now()).toEqual(protocolLeaseReceipt(f, a).expiresAt);
    expect(
        f.vault.sendRecoverLease(f.bob.address, 3, 1, { value: TEST_PAY }),
    ).toHaveSuccessfulTx<RestoreLease>({
        to: a.address,
    });
    expectProtocolLeaseDeleted(a);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
}

get fun `test fullscope delayed expiry after one year preserves custody and owner payment`() {
    val f = protocolSetup(false);
    val lease = protocolStart(f, f.alice.address, 910001);
    testing.setNow(lease.leaseState().expiresAt + 365 * 86400);
    expect(
        lease.sendFinishLease(f.bob.address, 1, { value: TEST_PAY }),
    ).toHaveSuccessfulTx({ to: lease.address });
    expectProtocolLeaseDeleted(lease);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(
        f.vault.sendWithdrawProfit(f.bob.address, 2, { value: TEST_PAY }),
    ).toHaveTx({
        from: f.vault.address,
        to: f.owner,
        value: PROTOCOL_OWNER_PRICE,
    });
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    f.vault.sendWithdrawNft(f.owner, 3, 0, { value: TEST_PAY });
    expect(protocolNftOwner()).toEqual(f.owner);
}

get fun `test fullscope fixed message budgets support doubled and fivefold gas prices`() {
    val f = protocolSetup();
    val original = testing.getConfig();
    var index = 0;
    repeat (2) {
        var expensive = original;
        var gas = expensive.getGasPrices(BASECHAIN);
        gas.other.gasPrice *= index == 0 ? 2 : 5;
        expensive.setGasPrices(gas, BASECHAIN);
        expect(testing.setConfig(expensive)).toBeTrue();
        val lease = protocolStart(f, f.alice.address, (910010 + index) as uint256);
        protocolFinish(f, lease);
        expect(
            f.vault.sendWithdrawProfit(f.bob.address, 1, { value: TEST_PAY }),
        ).toHaveTx({
            from: f.vault.address,
            to: f.owner,
            value: PROTOCOL_OWNER_PRICE,
        });
        expect(f.vault.vaultMoney().ownerDue).toEqual(0);
        expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
        index += 1;
    }
    expect(testing.setConfig(original)).toBeTrue();
    f.vault.sendWithdrawNft(f.owner, 2, 0, { value: TEST_PAY });
    expect(protocolNftOwner()).toEqual(f.owner);
}

get fun `test fullscope second mainnet gift collection supports rent return and payment`() {
    val otherNft = address("0:21c2fa7adca47decb5cef799c0a85c2fff281638087b6313ca66d736e2fc0418");
    val f = protocolSetup(true, true, true, otherNft, false);
    val metadata = net.runGetMethod<ProtocolNftData>(otherNft, "get_nft_data");
    expect(f.vault.cycleReceipt(1)).toEqual(null);
    val lease = protocolStart(f, f.alice.address, 910020);
    protocolFinish(f, lease);
    expect(
        f.vault.sendWithdrawProfit(f.bob.address, 1, { value: TEST_PAY }),
    ).toHaveTx({
        from: f.vault.address,
        to: f.owner,
        value: PROTOCOL_OWNER_PRICE,
    });
    f.vault.sendWithdrawNft(f.owner, 2, 0, { value: TEST_PAY });
    expect(protocolNftOwner(otherNft)).toEqual(f.owner);
    val after = net.runGetMethod<ProtocolNftData>(otherNft, "get_nft_data");
    expect(after.index).toEqual(metadata.index);
    expect(after.collection).toEqual(metadata.collection);
    expect(after.content!.hash()).toEqual(metadata.content!.hash());
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
}

fun storageRecoveryTopUp(from: address, target: address, value: coins): SendResultList {
    return net.send(
        from,
        createMessage({
            dest: target,
            value,
            bounce: BounceMode.NoBounce,
        }),
    );
}

fun storageRecoveryPayAndWithdraw(f: ProtocolFixture, price: coins = PROTOCOL_PRICE) {
    expect(f.vault.sendWithdrawProfit(f.bob.address, 1, { value: grams("0.5") })).toHaveTx({
        from: f.vault.address,
        to: f.owner,
        value: ownerProceeds(price),
    });
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    expect(f.vault.vaultMoney().lockedRent).toEqual(0);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
    f.vault.sendWithdrawNft(f.owner, 2, f.vault.listingPolicy().revision, { value: grams("0.5") });
    expect(protocolNftOwner()).toEqual(f.owner);
}

get fun `test storage recovery exhausted lease gas is replenished by real topup`() {
    val f = protocolSetup(false);
    val lease = protocolStart(f, f.alice.address, 920001);
    testing.setNow(lease.leaseState().expiresAt);
    setRefundTestBalance(lease.address, 0);
    val failed = lease.sendFinishLease(f.bob.address, 1, { value: 1 });
    expect(failed).toHaveTx({ to: lease.address, success: false });
    val description = failed.at(0).tx.load().description.load();
    assert (description is TlbTransOrd) throw 999;
    val compute = description.computePh;
    assert (compute is TlbTrComputeSkipped) throw 999;
    expect(compute.reason is TlbCSkipNoGas).toBeTrue();
    expect(lease.leaseState().phase).toEqual(LeasePhase.Active);
    expect(protocolNftOwner()).toEqual(lease.address);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(storageRecoveryTopUp(f.bob.address, lease.address, grams("0.5"))).toHaveSuccessfulTx({
        to: lease.address,
    });
    expect(
        lease.sendFinishLease(f.bob.address, 3, { value: grams("0.5") }),
    ).toHaveSuccessfulTx({ to: lease.address });
    expectProtocolLeaseDeleted(lease);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    storageRecoveryPayAndWithdraw(f);
}

get fun `test storage recovery fifty years pay real storage before complete recovery`() {
    val f = protocolSetup(false);
    val lease = protocolStart(f, f.alice.address, 920002);
    val elapsed = 50 * 365 * 86400;
    val leaseFee = testing.getAccountStorageFee(lease.address, elapsed)!;
    val vaultFee = testing.getAccountStorageFee(f.vault.address, elapsed)!;
    val nftFee = testing.getAccountStorageFee(PROTOCOL_NFT, elapsed)!;
    println("50-year storage lease={:gram} vault={:gram} NFT={:gram}", leaseFee, vaultFee, nftFee);
    testing.setNow(blockchain.now() + elapsed);
    val leaseTopup = net.send(
        f.bob.address,
        createMessage({ dest: lease.address, value: leaseFee +
                grams("1"), bounce: BounceMode.NoBounce }),
    );
    expect(leaseTopup).toHaveSuccessfulTx({ to: lease.address });
    val tx = leaseTopup.at(0).tx.load();
    val desc = tx.description.load();
    assert (desc is TlbTransOrd) throw 999;
    expect(desc.storagePh.unwrap().storageFeesCollected > 0).toBeTrue();
    expect(
        storageRecoveryTopUp(f.bob.address, f.vault.address, vaultFee + grams("1")),
    ).toHaveSuccessfulTx({
        to: f.vault.address,
    });
    storageRecoveryTopUp(f.bob.address, PROTOCOL_NFT, nftFee + grams("1"));
    expect(
        lease.sendFinishLease(f.bob.address, 3, { value: grams("0.5") }),
    ).toHaveSuccessfulTx({ to: lease.address });
    expectProtocolLeaseDeleted(lease);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    storageRecoveryPayAndWithdraw(f);
}

fun storageRecoverySnapshot(target: address): StateInit {
    val state = testing.getAccountState(target)!.storage.state;
    assert (state is TlbAccountStateActive) throw 999;
    return state.stateInit;
}

fun storageRecoveryRestore(
    from: address,
    target: address,
    snapshot: StateInit,
    value: coins,
): SendResultList {
    val topup = createMessage({ dest: target, value, bounce: BounceMode.NoBounce });
    var message = TlbMessageRelaxedGeneric.fromCell(topup.messageCell);
    message.init = TlbJust { value: TlbEitherRight { value: snapshot.toCell() } };
    return net.send(from, OutMessage { messageCell: message.toCell() });
}

get fun `test storage recovery deficient vault retains both creditors then pays after topup`() {
    val f = protocolSetup();
    adversarialAbort(f, f.alice.address, 920010);
    val lease = protocolStart(f, f.bob.address, 920011);
    setRefundTestBalance(f.vault.address, 0);
    val money = f.vault.vaultMoney().toCell().hash();
    expect(f.vault.sendWithdrawProfit(f.bob.address, 1, { value: grams("0.04") })).toHaveTx({
        to: f.vault.address,
        success: false,
        exitCode: ProtocolErrors.InsufficientCoverage,
    });
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    expect(
        f.vault.sendClaimRefund(f.bob.address, 2, f.alice.address, { value: grams("0.04") }),
    ).toHaveTx({
        to: f.vault.address,
        success: false,
        exitCode: ProtocolErrors.InsufficientCoverage,
    });
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    storageRecoveryTopUp(f.bob.address, f.vault.address, 2 * PROTOCOL_PRICE + grams("1"));
    expect(
        f.vault.sendClaimRefund(f.bob.address, 3, f.alice.address, { value: TEST_PAY }),
    ).toHaveTx({
        from: f.vault.address,
        to: f.alice.address,
        value: PROTOCOL_PRICE,
    });
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
    protocolFinish(f, lease);
    storageRecoveryPayAndWithdraw(f);
}

get fun `test storage recovery frozen lease and vault need saved state in addition to topup`() {
    val f = protocolSetup(false);
    val lease = protocolStart(f, f.alice.address, 920020);
    val leaseSnapshot = storageRecoverySnapshot(lease.address);
    val vaultSnapshot = storageRecoverySnapshot(f.vault.address);
    val elapsed = 40 * 365 * 86400;
    val limits = testing.getConfig().getGasPrices(BASECHAIN).other;
    val leaseFee = testing.getAccountStorageFee(lease.address, elapsed)!;
    val vaultFee = testing.getAccountStorageFee(f.vault.address, elapsed)!;
    expect(leaseFee > limits.freezeDueLimit && leaseFee < limits.deleteDueLimit).toBeTrue();
    expect(vaultFee > limits.freezeDueLimit && vaultFee < limits.deleteDueLimit).toBeTrue();
    setRefundTestBalance(lease.address, 0);
    setRefundTestBalance(f.vault.address, 0);
    testing.setNow(blockchain.now() + elapsed);
    val leaseFreeze = lease.sendFinishLease(f.bob.address, 1, { value: 1, bounce: true });
    expect(leaseFreeze.at(0).tx.load().endStatus).toEqual(TlbAccountStatus.Frozen);
    val vaultFreeze = f.vault.sendWithdrawProfit(f.bob.address, 1, { value: 1, bounce: true });
    expect(vaultFreeze.at(0).tx.load().endStatus).toEqual(TlbAccountStatus.Frozen);
    val frozenLease = testing.getAccountState(lease.address)!.storage.state;
    assert (frozenLease is TlbAccountStateFrozen) throw 999;
    expect(frozenLease.stateHash).toEqual(leaseSnapshot.toCell().hash());
    val frozenVault = testing.getAccountState(f.vault.address)!.storage.state;
    assert (frozenVault is TlbAccountStateFrozen) throw 999;
    expect(frozenVault.stateHash).toEqual(vaultSnapshot.toCell().hash());
    expect(protocolNftOwner()).toEqual(lease.address);
    val plainLease = storageRecoveryTopUp(f.bob.address, lease.address, leaseFee + grams("1"));
    expect(plainLease.at(0).tx.load().endStatus).toEqual(TlbAccountStatus.Frozen);
    val plainVault = storageRecoveryTopUp(
        f.bob.address,
        f.vault.address,
        vaultFee + PROTOCOL_PRICE + grams("1"),
    );
    expect(plainVault.at(0).tx.load().endStatus).toEqual(TlbAccountStatus.Frozen);
    expect(
        storageRecoveryRestore(f.bob.address, lease.address, leaseSnapshot, grams("0.5")),
    ).toHaveSuccessfulTx({
        to: lease.address,
    });
    expect(
        storageRecoveryRestore(f.bob.address, f.vault.address, vaultSnapshot, grams("0.5")),
    ).toHaveSuccessfulTx({
        to: f.vault.address,
    });
    expect(lease.leaseState().phase).toEqual(LeasePhase.Active);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    storageRecoveryTopUp(f.bob.address, PROTOCOL_NFT, grams("1"));
    expect(lease.sendFinishLease(f.bob.address, 2, { value: grams("0.5") })).toHaveSuccessfulTx({
        to: lease.address,
    });
    expectProtocolLeaseDeleted(lease);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    storageRecoveryPayAndWithdraw(f);
}

get fun `test storage recovery fifty years consume collateral but topup restores both creditors`() {
    val f = protocolSetup();
    adversarialAbort(f, f.alice.address, 920030);
    val lease = protocolStart(f, f.bob.address, 920031);
    val money = f.vault.vaultMoney().toCell().hash();
    setRefundTestBalance(f.vault.address, 2 * PROTOCOL_PRICE + P_RESERVE);
    val elapsed = 50 * 365 * 86400;
    val fee = testing.getAccountStorageFee(f.vault.address, elapsed)!;
    testing.setNow(blockchain.now() + elapsed);
    val failed = f.vault.sendWithdrawProfit(f.bob.address, 1, { value: grams("0.04") });
    expect(failed).toHaveFailedTx({ to: f
            .vault
            .address, exitCode: ProtocolErrors.InsufficientCoverage });
    val desc = failed.at(0).tx.load().description.load();
    assert (desc is TlbTransOrd) throw 999;
    expect(desc.storagePh.unwrap().storageFeesCollected >= fee).toBeTrue();
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    expect(testing.getAccountBalance(f.vault.address) < 2 * PROTOCOL_PRICE + P_RESERVE).toBeTrue();
    storageRecoveryTopUp(f.bob.address, f.vault.address, fee + grams("1"));
    expect(
        f.vault.sendClaimRefund(f.bob.address, 2, f.alice.address, { value: TEST_PAY }),
    ).toHaveTx({
        from: f.vault.address,
        to: f.alice.address,
        value: PROTOCOL_PRICE,
    });
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
    storageRecoveryTopUp(f.bob.address, lease.address, grams("1"));
    storageRecoveryTopUp(f.bob.address, PROTOCOL_NFT, grams("1"));
    expect(lease.sendFinishLease(f.bob.address, 3, { value: grams("0.5") })).toHaveSuccessfulTx({
        to: lease.address,
    });
    expectProtocolLeaseDeleted(lease);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    storageRecoveryPayAndWithdraw(f);
}

fun storageRecoveryDeleteAccount(
    from: address,
    target: address,
    elapsed: uint32 = 50 * 365 * 86400,
    priceMultiplier: uint64 = 100,
) {
    val original = testing.getConfig();
    var accelerated = original;
    var prices = accelerated.getStoragePrices();
    var entry = prices.findFirst();
    while (entry.isFound) {
        var price = entry.loadValue();
        price.bitPrice *= priceMultiplier;
        price.cellPrice *= priceMultiplier;
        prices.set(entry.getKey(), price);
        entry = prices.iterateNext(entry);
    }
    accelerated.setStoragePrices(prices);
    expect(testing.setConfig(accelerated)).toBeTrue();
    val balance = testing.getAccountBalance(target);
    val fee = testing.getAccountStorageFee(target, elapsed)!;
    val limits = original.getGasPrices(BASECHAIN).other;
    expect(fee > balance + limits.deleteDueLimit).toBeTrue();
    testing.setNow(blockchain.now() + elapsed);
    val trigger = createMessage({
        dest: target,
        value: 1,
        bounce: BounceMode.Only256BitsOfBody,
    });
    val freeze = net.send(from, trigger);
    expect(freeze.at(0).tx.load().endStatus).toEqual(TlbAccountStatus.Frozen);
    val freezeDescription = freeze.at(0).tx.load().description.load();
    assert (freezeDescription is TlbTransOrd) throw 999;
    expect(freezeDescription.storagePh.unwrap().storageFeesCollected).toEqual(balance);
    expect(
        freezeDescription.storagePh.unwrap().storageFeesDue.unwrap() > limits.deleteDueLimit,
    ).toBeTrue();
    val deleted = net.send(from, trigger);
    val deletedTx = deleted.at(0).tx.load();
    val description = deletedTx.description.load();
    assert (description is TlbTransOrd) throw 999;
    expect(description.storagePh.unwrap().statusChange is TlbAccDeleted).toBeTrue();
    expect(
        deletedTx.endStatus == TlbAccountStatus.NonExisting ||
            deletedTx.endStatus == TlbAccountStatus.Uninitialized,
    ).toBeTrue();
    val account = testing.getAccountState(target);
    if (account != null) {
        expect(account.storage.state is TlbAccountStateUninit).toBeTrue();
    }
    expect(testing.setConfig(original)).toBeTrue();
}

get fun `test storage recovery deleted active lease is recovered from vault journal after lost retry`() {
    val f = protocolSetup(false);
    val lease = protocolStart(f, f.alice.address, 930001);
    val snapshot = storageRecoverySnapshot(lease.address);
    val identity = lease.leaseIdentity().toCell();
    val initial = StateInit {
        fixedPrefixLength: null,
        special: null,
        code: snapshot.code,
        data: LeaseInit { identity }.toCell(),
        library: null,
    };
    expect(leaseDeployment(identity, snapshot.code!).calculateAddress()).toEqual(lease.address);
    expect(initial.toCell().hash() != snapshot.toCell().hash()).toBeTrue();
    storageRecoveryDeleteAccount(f.bob.address, lease.address);
    expect(protocolNftOwner()).toEqual(lease.address);
    val plain = storageRecoveryTopUp(f.bob.address, lease.address, grams("1"));
    expect(
        plain.at(0).tx.load().endStatus == TlbAccountStatus.Uninitialized ||
            plain.at(0).tx.load().endStatus == TlbAccountStatus.NonExisting,
    ).toBeTrue();
    val archived = storageRecoveryRestore(f.bob.address, lease.address, snapshot, grams("1"));
    val archivedDescription = archived.at(0).tx.load().description.load();
    assert (archivedDescription is TlbTransOrd) throw 999;
    val archivedCompute = archivedDescription.computePh;
    assert (archivedCompute is TlbTrComputeSkipped) throw 999;
    expect(archivedCompute.reason is TlbCSkipBadState).toBeTrue();
    expect(
        archived.at(0).tx.load().endStatus == TlbAccountStatus.Uninitialized ||
            archived.at(0).tx.load().endStatus == TlbAccountStatus.NonExisting,
    ).toBeTrue();
    expect(
        storageRecoveryRestore(f.bob.address, lease.address, initial, grams("1")),
    ).toHaveSuccessfulTx({
        to: lease.address,
    });
    expect(lease.leaseState().phase).toEqual(LeasePhase.AwaitingNft);
    expect(lease.leaseState().decision).toEqual(LeaseDecision.Unknown);
    expect(lease.leaseState().initialized).toBeFalse();
    expect(lease.sendFinishLease(f.bob.address, 1, { value: TEST_PAY })).toHaveFailedTx({
        to: lease.address,
        exitCode: ProtocolErrors.InvalidState,
    });
    storageRecoveryTopUp(f.bob.address, f.vault.address, grams("2"));
    lease.sendReconcileLease(f.bob.address, 2, { value: TEST_PAY });
    f.vault.sendRetryCycle(f.bob.address, 3, { value: TEST_PAY });
    expect(
        f.vault.sendRecoverVault(f.bob.address, 4, { value: TEST_PAY }),
    ).toHaveFailedTx({
        to: f.vault.address,
        exitCode: ProtocolErrors.InvalidState,
    });
    expect(protocolNftOwner()).toEqual(lease.address);
    expect(lease.leaseState().decision).toEqual(LeaseDecision.Unknown);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Active);
    expect(
        f
            .vault
            .sendWithdrawNft(
                f.owner,
                5,
                f.vault.listingPolicy().revision,
                { value: TEST_PAY },
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InvalidState });
    val money = f.vault.vaultMoney().toCell().hash();
    val cycle = f.vault.cycleReceipt(1)!.toCell().hash();
    val lost = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: f.vault.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: RecoverLease {
                queryId: 6,
                sequence: 1,
            },
        }),
    );
    lost.executeN(1);
    lost.close();
    expect(f.vault.cycleReceipt(1)!.toCell().hash()).toEqual(cycle);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    expect(lease.leaseState().decision).toEqual(LeaseDecision.Unknown);
    val diagnosticRestore = f.vault.sendRecoverLease(f.bob.address, 7, 1, { value: TEST_PAY });
    expect(diagnosticRestore).toHaveSuccessfulTx<RestoreLease>({
        to: lease.address,
    });
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expectProtocolLeaseDeleted(lease);
    expect(protocolLeaseReceipt(f, lease).startedAt).toEqual(f.vault.cycleReceipt(1)!.startedAt);
    expect(protocolLeaseReceipt(f, lease).expiresAt).toEqual(f.vault.cycleReceipt(1)!.expiresAt);
    expect(f.vault.cycleReceipt(1)!.accounted).toBeTrue();
    expect(f.vault.cycleReceipt(1)!.returned).toBeTrue();
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    f.vault.sendRecoverLease(f.alice.address, 8, 1, { value: TEST_PAY });
    expectProtocolLeaseDeleted(lease);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    expect(
        f.vault.sendWithdrawProfit(f.bob.address, 5, { value: TEST_PAY }),
    ).toHaveTx({
        from: f.vault.address,
        to: f.owner,
        value: PROTOCOL_OWNER_PRICE,
    });
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    f
        .vault
        .sendWithdrawNft(
            f.owner,
            9,
            f.vault.listingPolicy().revision,
            { value: TEST_PAY },
        );
    expect(protocolNftOwner()).toEqual(f.owner);
}

get fun `test storage recovery deleted idle vault can recover NFT but loses both creditor records`() {
    val f = protocolSetup();
    adversarialAbort(f, f.alice.address, 930010);
    val lease = protocolStart(f, f.bob.address, 930011);
    protocolFinish(f, lease);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
    val snapshot = storageRecoverySnapshot(f.vault.address);
    val record = f.factory.vaultRecord(vaultId(f.vault.vaultIdentity()))!;
    val initial = StateInit {
        fixedPrefixLength: null,
        special: null,
        code: snapshot.code,
        data: record.boot,
        library: null,
    };
    expect(vaultDeployment(record.boot.load(), snapshot.code!).calculateAddress()).toEqual(
        f.vault.address,
    );
    expect(initial.toCell().hash() != snapshot.toCell().hash()).toBeTrue();
    storageRecoveryDeleteAccount(f.bob.address, f.vault.address);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    val plain = storageRecoveryTopUp(f.bob.address, f.vault.address, grams("1"));
    expect(
        plain.at(0).tx.load().endStatus == TlbAccountStatus.Uninitialized ||
            plain.at(0).tx.load().endStatus == TlbAccountStatus.NonExisting,
    ).toBeTrue();
    val archived = storageRecoveryRestore(f.bob.address, f.vault.address, snapshot, grams("1"));
    val archivedDescription = archived.at(0).tx.load().description.load();
    assert (archivedDescription is TlbTransOrd) throw 999;
    val archivedCompute = archivedDescription.computePh;
    assert (archivedCompute is TlbTrComputeSkipped) throw 999;
    expect(archivedCompute.reason is TlbCSkipBadState).toBeTrue();
    expect(
        archived.at(0).tx.load().endStatus == TlbAccountStatus.Uninitialized ||
            archived.at(0).tx.load().endStatus == TlbAccountStatus.NonExisting,
    ).toBeTrue();
    storageRecoveryTopUp(f.bob.address, f.factory.address, grams("2"));
    expect(
        f
            .factory
            .sendRetryCreateVault(
                f.bob.address,
                10,
                vaultId(record.boot.load().identity.load()),
                { value: createBudget(protocolFeeConfig()) },
            ),
    ).toHaveSuccessfulTx<EnsureVault>({ to: f.vault.address });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    expect(f.vault.listingPolicy().autoRelist).toBeFalse();
    expect(f.vault.vaultRuntime().sequence).toEqual(0);
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
    expect(f.vault.cycleReceipt(1)).toEqual(null);
    expect(f.vault.cycleReceipt(2)).toEqual(null);
    expect(
        f.vault.sendWithdrawProfit(f.bob.address, 1, { value: TEST_PAY }),
    ).toHaveFailedTx({
        to: f.vault.address,
        exitCode: ProtocolErrors.NothingDue,
    });
    expect(
        f.vault.sendClaimRefund(f.bob.address, 2, f.alice.address, { value: TEST_PAY }),
    ).toHaveFailedTx({
        to: f.vault.address,
        exitCode: ProtocolErrors.NothingDue,
    });
    storageRecoveryTopUp(f.bob.address, PROTOCOL_NFT, grams("1"));
    expect(
        f.vault.sendRecoverVault(f.bob.address, 3, { value: TEST_PAY }),
    ).toHaveSuccessfulTx({
        to: f.vault.address,
    });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    f
        .vault
        .sendWithdrawNft(
            f.owner,
            4,
            f.vault.listingPolicy().revision,
            { value: TEST_PAY },
        );
    expect(protocolNftOwner()).toEqual(f.owner);
}

fun recoveryCheckpoint(f: ProtocolFixture, sequence: uint64): RestoreLease {
    val cycle = f.vault.cycleReceipt(sequence)!;
    return {
        sequence,
        identityHash: cycle.identity.hash(),
        startDeadline: cycle.startDeadline,
        decision: cycle.decision,
        startedAt: cycle.startedAt,
        expiresAt: cycle.expiresAt,
        terminal: cycle.terminal,
    };
}

get fun `test lease recovery deleted one second before expiry preserves original active term`() {
    val f = protocolSetup(false);
    val lease = protocolStart(f, f.alice.address, 940001);
    val original = lease.leaseState();
    val money = f.vault.vaultMoney().toCell().hash();
    storageRecoveryDeleteAccount(
        f.bob.address,
        lease.address,
        original.expiresAt - 1 - blockchain.now(),
        100000000,
    );
    val restoreTrace = f.vault.sendRecoverLease(f.bob.address, 1, 1, { value: TEST_PAY });
    expect(restoreTrace.at(0).outMessages.size()).toEqual(3);
    val outgoing = TlbMessage<RemainingBitsAndRefs, TlbInternalMessage>.fromCell(
        restoreTrace.at(0).outMessages.get(1),
    );
    val init = outgoing.init.unwrap();
    val sentInit = match (init) {
        TlbEitherLeft => init.value,
        TlbEitherRight => init.value.load(),
    };
    val (_, addressHash) = lease.address.getWorkchainAndHash();
    expect(sentInit.toCell().hash()).toEqual(addressHash);
    expect(sentInit.code!).toEqual(build("RentalLease"));
    expect(sentInit.data!.hash()).toEqual(original.boot.hash());
    expect(restoreTrace).toHaveSuccessfulTx<RestoreLease>({ to: lease.address });
    expect(lease.leaseState().phase).toEqual(LeasePhase.Active);
    expect(lease.leaseState().startedAt).toEqual(original.startedAt);
    expect(lease.leaseState().expiresAt).toEqual(original.expiresAt);
    expect(lease.leaseState().startDeadline).toEqual(original.startDeadline);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Active);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    expect(protocolNftOwner()).toEqual(lease.address);
    expect(lease.sendFinishLease(f.bob.address, 2, { value: TEST_PAY })).toHaveFailedTx({
        to: lease.address,
        exitCode: ProtocolErrors.NotExpired,
    });
    f.vault.sendRecoverLease(f.owner, 3, 1, { value: TEST_PAY });
    expect(protocolNftOwner()).toEqual(lease.address);
    expect(lease.leaseState().expiresAt).toEqual(original.expiresAt);
    testing.setNow(original.expiresAt);
    lease.sendFinishLease(f.alice.address, 4, { value: TEST_PAY });
    expectProtocolLeaseDeleted(lease);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    storageRecoveryPayAndWithdraw(f);
}

get fun `test lease recovery rejects invalid checkpoints without changing custody or credits`() {
    val f = protocolSetup();
    val lease = protocolStart(f, f.alice.address, 940010);
    val checkpoint = recoveryCheckpoint(f, 1);
    val child = lease.leaseState().toCell().hash();
    val money = f.vault.vaultMoney().toCell().hash();
    var index = 0;
    repeat (15) {
        var invalid = checkpoint;
        if (index == 0) {
            invalid.sequence += 1;
        }
        if (index == 1) {
            invalid.identityHash ^= 1;
        }
        if (index == 2) {
            invalid.startDeadline = 0;
        }
        if (index == 3) {
            invalid.startDeadline += 1;
        }
        if (index == 4) {
            invalid.expiresAt += 1;
        }
        if (index == 5) {
            invalid.startedAt += 1;
            invalid.expiresAt += 1;
        }
        if (index == 6) {
            invalid.terminal = true;
        }
        if (index == 7) {
            invalid.decision = LeaseDecision.Unknown;
        }
        if (index == 8) {
            invalid.decision = LeaseDecision.Aborted;
            invalid.startedAt = 0;
            invalid.expiresAt = 0;
            invalid.terminal = true;
        }
        if (index == 9) {
            invalid.startedAt = invalid.startDeadline;
            invalid.expiresAt = invalid.startedAt + PROTOCOL_DURATION;
        }
        if (index == 10) {
            invalid.startedAt = 0;
            invalid.expiresAt = PROTOCOL_DURATION;
        }
        if (index >= 11) {
            invalid.decision = index == 14 ? LeaseDecision.Unknown : LeaseDecision.Aborted;
            invalid.startedAt = index == 12 ? 1 : 0;
            invalid.expiresAt = index == 13 ? 1 : 0;
            invalid.terminal = index != 11;
        }
        val expected = index == 0 || index == 1 || index == 3
            ? ProtocolErrors.InvalidIdentity
            : (index == 2 || index == 4
                ? ProtocolErrors.InvalidTerms
                : (index == 5 || index == 8
                    ? ProtocolErrors.ConflictingDecision
                    : (index == 6 ? ProtocolErrors.NotExpired : ProtocolErrors.InvalidState)));
        val code = index == 9 || index == 10
            ? ProtocolErrors.InvalidTerms
            : (index >= 11 ? ProtocolErrors.InvalidState : expected);
        expect(
            lease.sendAny(f.vault.address, invalid.toCell(), { value: TEST_PAY }),
        ).toHaveFailedTx({
            to: lease.address,
            exitCode: code,
        });
        expect(lease.leaseState().toCell().hash()).toEqual(child);
        expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
        expect(protocolNftOwner()).toEqual(lease.address);
        index += 1;
    }
    expect(
        f.vault.sendRecoverLease(f.bob.address, 1, 1, { value: TEST_PAY }),
    ).toHaveSuccessfulTx<RestoreLease>({
        to: lease.address,
    });
    expect(lease.leaseState().toCell().hash()).toEqual(child);
    protocolFinish(f, lease);
    expect(
        f.vault.sendRecoverLease(f.bob.address, 2, 1, { value: TEST_PAY }),
    ).toHaveSuccessfulTx<RestoreLease>({
        to: lease.address,
    });
    expectProtocolLeaseDeleted(lease);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    storageRecoveryPayAndWithdraw(f);
}

get fun `test lease recovery public command rejects underfunding unknown and undecided cycles`() {
    val f = protocolSetup();
    val lease = pendingLeaseForMutation(f, 940020);
    val runtime = f.vault.vaultRuntime().toCell().hash();
    val money = f.vault.vaultMoney().toCell().hash();
    expect(
        f
            .vault
            .sendRecoverLease(
                f.bob.address,
                1,
                1,
                { value: f.vault.minimumValue(0x5256000a, 0) - 1 },
            ),
    ).toHaveFailedTx({
        to: f.vault.address,
        exitCode: ProtocolErrors.InsufficientBudget,
    });
    expect(
        f.vault.sendRecoverLease(f.bob.address, 2, 999, { value: TEST_PAY }),
    ).toHaveFailedTx({
        to: f.vault.address,
        exitCode: ProtocolErrors.UnknownRecord,
    });
    expect(
        f.vault.sendRecoverLease(f.bob.address, 3, 1, { value: TEST_PAY }),
    ).toHaveFailedTx({
        to: f.vault.address,
        exitCode: ProtocolErrors.InvalidState,
    });
    expect(lease.leaseState().decision).toEqual(LeaseDecision.Unknown);
    expect(f.vault.vaultRuntime().toCell().hash()).toEqual(runtime);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    expect(protocolNftOwner()).toEqual(f.vault.address);
}

get fun `test lease recovery deleted historical account returns an unnotified late NFT`() {
    val f = protocolSetup();
    val lease = protocolStart(f, f.alice.address, 940030);
    protocolFinish(f, lease);
    f
        .vault
        .sendWithdrawNft(
            f.owner,
            1,
            f.vault.listingPolicy().revision,
            { value: TEST_PAY },
        );
    expect(protocolNftOwner()).toEqual(f.owner);
    expectProtocolLeaseDeleted(lease);
    storageRecoveryTopUp(f.bob.address, f.vault.address, grams("2"));
    storageRecoveryTopUp(f.bob.address, PROTOCOL_NFT, grams("1"));
    protocolMoveNft(f.owner, lease.address, emptyProtocolPayload(), 0);
    expect(protocolNftOwner()).toEqual(lease.address);
    val money = f.vault.vaultMoney().toCell().hash();
    f.vault.sendRecoverLease(f.bob.address, 2, 1, { value: TEST_PAY });
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expectProtocolLeaseDeleted(lease);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    f.vault.sendRecoverVault(f.bob.address, 3, { value: TEST_PAY });
    storageRecoveryPayAndWithdraw(f);
}

get fun `test lease recovery historical restore cannot interrupt a later rental or duplicate payment`() {
    val f = protocolSetup();
    val old = protocolStart(f, f.alice.address, 940040);
    protocolFinish(f, old);
    expectProtocolLeaseDeleted(old);
    storageRecoveryTopUp(f.bob.address, f.vault.address, grams("2"));
    storageRecoveryTopUp(f.bob.address, PROTOCOL_NFT, grams("1"));
    val current = protocolStart(f, f.bob.address, 940041);
    val runtime = f.vault.vaultRuntime().toCell().hash();
    val money = f.vault.vaultMoney().toCell().hash();
    val child = current.leaseState().toCell().hash();
    var index = 0;
    repeat (2) {
        f.vault.sendRecoverLease(f.alice.address, 1, 1, { value: TEST_PAY });
        expectProtocolLeaseDeleted(old);
        expect(protocolNftOwner()).toEqual(current.address);
        expect(current.leaseState().toCell().hash()).toEqual(child);
        expect(f.vault.vaultRuntime().toCell().hash()).toEqual(runtime);
        expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
        index += 1;
    }
    protocolFinish(f, current);
    expect(
        f.vault.sendWithdrawProfit(f.bob.address, 2, { value: TEST_PAY }),
    ).toHaveTx({
        from: f.vault.address,
        to: f.owner,
        value: 2 * PROTOCOL_OWNER_PRICE,
    });
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    f
        .vault
        .sendWithdrawNft(
            f.owner,
            3,
            f.vault.listingPolicy().revision,
            { value: TEST_PAY },
        );
    expect(protocolNftOwner()).toEqual(f.owner);
}

get fun `test lease recovery deleted aborted account preserves the single renter refund`() {
    val f = protocolSetup();
    val lease = adversarialAbort(f, f.alice.address, 940050);
    expectProtocolLeaseDeleted(lease);
    storageRecoveryTopUp(f.bob.address, f.vault.address, grams("2"));
    val money = f.vault.vaultMoney().toCell().hash();
    f.vault.sendRecoverLease(f.bob.address, 1, 1, { value: TEST_PAY });
    expect(protocolLeaseReceipt(f, lease).decision).toEqual(LeaseDecision.Aborted);
    expectProtocolLeaseDeleted(lease);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    expect(
        f.vault.sendClaimRefund(f.bob.address, 2, f.alice.address, { value: TEST_PAY }),
    ).toHaveTx({
        from: f.vault.address,
        to: f.alice.address,
        value: PROTOCOL_PRICE,
    });
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
    storageRecoveryTopUp(f.bob.address, PROTOCOL_NFT, grams("1"));
    f
        .vault
        .sendWithdrawNft(
            f.owner,
            3,
            f.vault.listingPolicy().revision,
            { value: TEST_PAY },
        );
    expect(protocolNftOwner()).toEqual(f.owner);
}

fun vaultRecoveryFinish(f: ProtocolFixture) {
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
    expect(f.vault.vaultMoney().lockedRent).toEqual(0);
    f.vault.sendRecoverVault(f.bob.address, 1, { value: TEST_PAY });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    expect(f.vault.listingPolicy().autoRelist).toBeFalse();
    expect(f.vault.vaultRuntime().factoryConfirmed).toBeTrue();
    expect(
        f
            .vault
            .sendWithdrawNft(
                f.bob.address,
                2,
                f.vault.listingPolicy().revision,
                { value: TEST_PAY },
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.Unauthorized });
    f
        .vault
        .sendWithdrawNft(
            f.owner,
            3,
            f.vault.listingPolicy().revision,
            { value: TEST_PAY },
        );
    expect(protocolNftOwner()).toEqual(f.owner);
}

get fun `test vault recovery deleted vault preserves immutable deadline of surviving active lease`() {
    val f = protocolSetup();
    val lease = protocolStart(f, f.alice.address, 950001);
    val identity = lease.leaseIdentity();
    val key = vaultId(f.vault.vaultIdentity());
    val child = lease.leaseState().toCell().hash();
    storageRecoveryDeleteAccount(f.bob.address, f.vault.address, 120, 100000000);
    expect(
        lease.sendEmergencyReturnNft(f.bob.address, 1, { value: TEST_PAY }),
    ).toHaveFailedTx({
        to: lease.address,
        exitCode: ProtocolErrors.NotExpired,
    });
    testing.setNow(identity.emergencyReturnAt() - 1);
    expect(
        f
            .factory
            .sendRecoverRentalNft(
                f.bob.address,
                2,
                key,
                identity,
                { value: recoveryBudget(protocolFeeConfig()) },
            ),
    ).toHaveFailedTx({ to: f.factory.address, exitCode: ProtocolErrors.NotExpired });
    expect(lease.leaseState().toCell().hash()).toEqual(child);
    expect(protocolNftOwner()).toEqual(lease.address);
    testing.setNow(identity.emergencyReturnAt());
    expect(
        f
            .factory
            .sendRecoverRentalNft(
                f.bob.address,
                3,
                key,
                identity,
                { value: recoveryBudget(protocolFeeConfig()) },
            ),
    ).toHaveSuccessfulTx<EmergencyReturnNft>({ to: lease.address });
    expect(f.vault.vaultIdentity().owner).toEqual(f.owner);
    expect(f.vault.cycleReceipt(1)).toEqual(null);
    vaultRecoveryFinish(f);
}

get fun `test vault recovery both deleted accounts recover through immutable identity after lost messages`() {
    val f = protocolSetup();
    val lease = protocolStart(f, f.alice.address, 950010);
    val identity = lease.leaseIdentity();
    val key = vaultId(f.vault.vaultIdentity());
    val record = f.factory.vaultRecord(key)!.toCell().hash();
    storageRecoveryDeleteAccount(f.bob.address, f.vault.address, 120, 100000000);
    storageRecoveryDeleteAccount(f.bob.address, lease.address, 120, 100000000);
    testing.setNow(identity.emergencyReturnAt());
    val lost = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: f.factory.address,
            value: recoveryBudget(protocolFeeConfig()),
            bounce: BounceMode.NoBounce,
            body: RecoverRentalNft {
                queryId: 1,
                vaultId: key,
                identity: identity.toCell(),
            },
        }),
    );
    val root = lost.executeN(1);
    expect(root.at(0).outMessages.size() >= 4).toBeTrue();
    expect(root.at(0).outMessages.size() <= 5).toBeTrue();
    lost.close();
    expect(protocolNftOwner()).toEqual(lease.address);
    expect(f.factory.vaultRecord(key)!.toCell().hash()).toEqual(record);
    expect(
        f
            .factory
            .sendRecoverRentalNft(
                f.bob.address,
                2,
                key,
                identity,
                { value: recoveryBudget(protocolFeeConfig()) },
            ),
    ).toHaveSuccessfulTx<EmergencyReturnNft>({ to: lease.address });
    expect(lease.leaseState().decision).toEqual(LeaseDecision.Unknown);
    expect(lease.leaseState().initialized).toBeFalse();
    expect(f.vault.vaultRuntime().sequence).toEqual(0);
    expect(f.vault.cycleReceipt(1)).toEqual(null);
    vaultRecoveryFinish(f);
    f
        .factory
        .sendRecoverRentalNft(
            f.alice.address,
            3,
            key,
            identity,
            { value: recoveryBudget(protocolFeeConfig()) },
        );
    expect(protocolNftOwner()).toEqual(f.owner);
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
}

get fun `test vault recovery false early identity derives another child and cannot shorten real lease`() {
    val f = protocolSetup();
    val lease = protocolStart(f, f.alice.address, 950020);
    val identity = lease.leaseIdentity();
    val key = vaultId(f.vault.vaultIdentity());
    storageRecoveryDeleteAccount(f.bob.address, f.vault.address, 120, 100000000);
    storageRecoveryDeleteAccount(f.bob.address, lease.address, 120, 100000000);
    var falseIdentity = identity;
    falseIdentity.startDeadline = 1;
    val fakeChild = leaseDeployment(
        falseIdentity.toCell(),
        build("RentalLease"),
    ).calculateAddress();
    expect(fakeChild).toNotEqual(lease.address);
    prepareProtocolAccount(fakeChild);
    f
        .factory
        .sendRecoverRentalNft(
            f.bob.address,
            1,
            key,
            falseIdentity,
            { value: recoveryBudget(protocolFeeConfig()) },
        );
    expect(protocolNftOwner()).toEqual(lease.address);
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
    expect(
        f
            .factory
            .sendRecoverRentalNft(
                f.bob.address,
                2,
                key,
                identity,
                { value: recoveryBudget(protocolFeeConfig()) },
            ),
    ).toHaveFailedTx({ to: f.factory.address, exitCode: ProtocolErrors.NotExpired });
    testing.setNow(identity.emergencyReturnAt());
    f
        .factory
        .sendRecoverRentalNft(
            f.alice.address,
            3,
            key,
            identity,
            { value: recoveryBudget(protocolFeeConfig()) },
        );
    vaultRecoveryFinish(f);
}

get fun `test vault recovery rejects wrong vault owner NFT budget and invalid immutable times`() {
    val f = protocolSetup();
    val lease = protocolStart(f, f.alice.address, 950030);
    val identity = lease.leaseIdentity();
    val key = vaultId(f.vault.vaultIdentity());
    val factory = f.factory.vaultRecord(key)!.toCell().hash();
    val runtime = f.vault.vaultRuntime().toCell().hash();
    val money = f.vault.vaultMoney().toCell().hash();
    val child = lease.leaseState().toCell().hash();
    expect(
        f
            .factory
            .sendRecoverRentalNft(
                f.bob.address,
                1,
                key,
                identity,
                { value: recoveryBudget(protocolFeeConfig()) - 1 },
            ),
    ).toHaveFailedTx({ to: f.factory.address, exitCode: ProtocolErrors.InsufficientBudget });
    expect(
        f
            .factory
            .sendRecoverRentalNft(
                f.bob.address,
                2,
                key ^ 1,
                identity,
                { value: recoveryBudget(protocolFeeConfig()) },
            ),
    ).toHaveFailedTx({ to: f.factory.address, exitCode: ProtocolErrors.UnknownRecord });
    expect(
        lease.sendEmergencyReturnNft(f.bob.address, 3, { value: emergencyBudget() - 1 }),
    ).toHaveFailedTx({
        to: lease.address,
        exitCode: ProtocolErrors.InsufficientBudget,
    });
    var index = 0;
    repeat (6) {
        var invalid = identity;
        if (index == 0) {
            invalid.vault = f.bob.address;
        }
        if (index == 1) {
            invalid.nft = f.bob.address;
        }
        if (index == 2) {
            var parties = invalid.parties.load();
            parties.owner = f.bob.address;
            invalid.parties = parties.toCell();
        }
        if (index == 3) {
            invalid.startDeadline = 0;
        }
        if (index == 4) {
            invalid.startDeadline = 0xffffffff;
        }
        if (index == 5) {
            var quote = invalid.quote.load();
            quote.duration = 0;
            invalid.quote = quote.toCell();
        }
        expect(
            f
                .factory
                .sendRecoverRentalNft(
                    f.bob.address,
                    4,
                    key,
                    invalid,
                    { value: recoveryBudget(protocolFeeConfig()) },
                ),
        ).toHaveFailedTx({
            to: f.factory.address,
            exitCode: index < 3 ? ProtocolErrors.InvalidIdentity : ProtocolErrors.InvalidTerms,
        });
        expect(f.factory.vaultRecord(key)!.toCell().hash()).toEqual(factory);
        expect(f.vault.vaultRuntime().toCell().hash()).toEqual(runtime);
        expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
        expect(lease.leaseState().toCell().hash()).toEqual(child);
        expect(protocolNftOwner()).toEqual(lease.address);
        index += 1;
    }
}

get fun `test vault recovery emergency exit preserves normal accounting when journal survives`() {
    val f = protocolSetup();
    val lease = protocolStart(f, f.alice.address, 950040);
    val identity = lease.leaseIdentity();
    val money = f.vault.vaultMoney().toCell().hash();
    testing.setNow(identity.emergencyReturnAt());
    expect(
        lease.sendEmergencyReturnNft(f.bob.address, 1, { value: TEST_PAY }),
    ).toHaveSuccessfulTx({
        to: lease.address,
    });
    expectProtocolLeaseDeleted(lease);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Ready);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    storageRecoveryPayAndWithdraw(f);
}

get fun `test vault recovery old emergency exit cannot affect a later active rental`() {
    val f = protocolSetup();
    val old = protocolStart(f, f.alice.address, 950050);
    val identity = old.leaseIdentity();
    val key = vaultId(f.vault.vaultIdentity());
    protocolFinish(f, old);
    val current = protocolStart(f, f.bob.address, 950051);
    testing.setNow(identity.emergencyReturnAt());
    val runtime = f.vault.vaultRuntime().toCell().hash();
    val money = f.vault.vaultMoney().toCell().hash();
    val child = current.leaseState().toCell().hash();
    f
        .factory
        .sendRecoverRentalNft(
            f.alice.address,
            1,
            key,
            identity,
            { value: recoveryBudget(protocolFeeConfig()) },
        );
    expect(protocolNftOwner()).toEqual(current.address);
    expect(current.leaseState().toCell().hash()).toEqual(child);
    expect(f.vault.vaultRuntime().toCell().hash()).toEqual(runtime);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    protocolFinish(f, current);
    expect(
        f.vault.sendWithdrawProfit(f.bob.address, 2, { value: TEST_PAY }),
    ).toHaveTx({
        from: f.vault.address,
        to: f.owner,
        value: 2 * PROTOCOL_OWNER_PRICE,
    });
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    f
        .vault
        .sendWithdrawNft(
            f.owner,
            3,
            f.vault.listingPolicy().revision,
            { value: TEST_PAY },
        );
    expect(protocolNftOwner()).toEqual(f.owner);
}

get fun `test vault recovery pauses erased preferences until owner explicitly relists without redeposit`() {
    val f = protocolSetup();
    val old = protocolStart(f, f.alice.address, 950060);
    val identity = old.leaseIdentity();
    val key = vaultId(f.vault.vaultIdentity());
    f
        .vault
        .sendUpdateTerms(
            f.owner,
            1,
            f.vault.listingPolicy().revision,
            PROTOCOL_PRICE,
            2,
            2,
            DiscountSchedule {},
            { value: TEST_PAY },
        );
    f
        .vault
        .sendSetAutoRelist(
            f.owner,
            2,
            f.vault.listingPolicy().revision,
            false,
            { value: TEST_PAY },
        );
    storageRecoveryDeleteAccount(f.bob.address, f.vault.address, 120, 100000000);
    storageRecoveryDeleteAccount(f.bob.address, old.address, 120, 100000000);
    testing.setNow(identity.emergencyReturnAt());
    f
        .factory
        .sendRecoverRentalNft(
            f.bob.address,
            3,
            key,
            identity,
            { value: recoveryBudget(protocolFeeConfig()) },
        );
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(f.vault.vaultRuntime().factoryConfirmed).toBeTrue();
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    expect(f.vault.listingPolicy().autoRelist).toBeFalse();
    expect(f.vault.listingPolicy().revision > 2).toBeTrue();
    expectRejectedRentUnchanged(f, protocolRent(f, 950061).toCell());
    expect(
        f
            .vault
            .sendPublishListing(
                f.bob.address,
                4,
                f.vault.listingPolicy().revision,
                { value: TEST_PAY },
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.Unauthorized });
    f
        .vault
        .sendUpdateTerms(
            f.owner,
            5,
            f.vault.listingPolicy().revision,
            PROTOCOL_PRICE,
            2,
            2,
            DiscountSchedule {},
            { value: TEST_PAY },
        );
    f
        .vault
        .sendSetAutoRelist(
            f.owner,
            6,
            f.vault.listingPolicy().revision,
            true,
            { value: TEST_PAY },
        );
    val current = protocolStart(f, f.bob.address, 950062);
    expect(current.address).toNotEqual(old.address);
    protocolFinish(f, current);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Ready);
    expect(f.vault.vaultMoney().ownerDue).toEqual(2 * PROTOCOL_OWNER_PRICE);
    expect(
        f.vault.sendWithdrawProfit(f.bob.address, 7, { value: TEST_PAY }),
    ).toHaveTx({
        from: f.vault.address,
        to: f.owner,
        value: 2 * PROTOCOL_OWNER_PRICE,
    });
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    f
        .vault
        .sendWithdrawNft(
            f.owner,
            8,
            f.vault.listingPolicy().revision,
            { value: TEST_PAY },
        );
    expect(protocolNftOwner()).toEqual(f.owner);
}

get fun `test vault recovery priming commands cannot bypass owner confirmation after deletion`() {
    val f = protocolSetup();
    val lease = protocolStart(f, f.alice.address, 950070);
    val identity = lease.leaseIdentity();
    val key = vaultId(f.vault.vaultIdentity());
    val boot = f.factory.vaultRecord(key)!.boot.load();
    storageRecoveryDeleteAccount(f.bob.address, f.vault.address, 120, 100000000);
    storageRecoveryDeleteAccount(f.bob.address, lease.address, 120, 100000000);
    val recreated = RentalVault.fromStorage(boot);
    expect(recreated.address).toEqual(f.vault.address);
    recreated.deploy(f.bob.address, { value: TEST_PAY });
    recreated.deploy(f.bob.address, { value: TEST_PAY });
    expect(f.vault.vaultRuntime().factoryConfirmed).toBeFalse();
    f.vault.sendRecoverVault(f.bob.address, 1, { value: TEST_PAY });
    expect(f.vault.vaultRuntime().factoryConfirmed).toBeFalse();
    expectRejectedRentUnchanged(f, protocolRent(f, 950071).toCell());
    testing.setNow(identity.emergencyReturnAt());
    f
        .factory
        .sendRecoverRentalNft(
            f.alice.address,
            2,
            key,
            identity,
            { value: recoveryBudget(protocolFeeConfig()) },
        );
    expect(f.vault.vaultRuntime().factoryConfirmed).toBeTrue();
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    vaultRecoveryFinish(f);
}

fun independentRecoveryFactoryProof(f: ProtocolFixture): StateInit {
    val proof = StateInit {
        fixedPrefixLength: null,
        special: null,
        code: build("RentalFactory"),
        data: FactoryStorage { config: f.factory.factoryInfo().toCell() }.toCell(),
        library: null,
    };
    expect(AutoDeployAddress { stateInit: proof.toCell() }.calculateAddress()).toEqual(
        f.factory.address,
    );
    return proof;
}

fun independentRecoveryNoFactory(f: ProtocolFixture) {
    val account = testing.getAccountState(f.factory.address);
    if (account != null) {
        expect(account.storage.state is TlbAccountStateUninit).toBeTrue();
    }
}

fun independentRecoveryRecreate(f: ProtocolFixture, boot: VaultInit, identity: LeaseIdentity) {
    val vault = RentalVault.fromStorage(boot);
    val lease = RentalLease.fromStorage({ identity: identity.toCell() });
    expect(vault.address).toEqual(f.vault.address);
    vault.deploy(f.bob.address, { value: TEST_PAY });
    vault.deploy(f.bob.address, { value: TEST_PAY });
    lease.deploy(f.bob.address, { value: TEST_PAY });
    lease.deploy(f.bob.address, { value: TEST_PAY });
    expect(f.vault.vaultRuntime().factoryConfirmed).toBeFalse();
    expect(lease.leaseState().decision).toEqual(LeaseDecision.Unknown);
    expect(lease.leaseState().initialized).toBeFalse();
    independentRecoveryNoFactory(f);
}

get fun `test independent recovery triple deletion returns NFT without recreating factory or registry`() {
    val f = protocolSetup();
    val lease = protocolStart(f, f.alice.address, 960001);
    val identity = lease.leaseIdentity();
    val boot = f.factory.vaultRecord(vaultId(f.vault.vaultIdentity()))!.boot.load();
    val proof = independentRecoveryFactoryProof(f);
    storageRecoveryDeleteAccount(f.bob.address, f.vault.address, 120, 100000000);
    storageRecoveryDeleteAccount(f.bob.address, lease.address, 120, 100000000);
    storageRecoveryDeleteAccount(f.bob.address, f.factory.address, 120, 1000000000);
    independentRecoveryRecreate(f, boot, identity);
    expect(
        f.vault.sendRecoverVaultFromProof(f.owner, 1, proof, { value: TEST_PAY }),
    ).toHaveSuccessfulTx({
        to: f.vault.address,
    });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    expect(f.vault.vaultRuntime().factoryConfirmed).toBeTrue();
    expect(f.vault.listingPolicy().autoRelist).toBeFalse();
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
    expect(f.vault.cycleReceipt(1)).toEqual(null);
    expect(f.vault.sendRecoverLease(f.owner, 2, 1, { value: TEST_PAY })).toHaveFailedTx({
        to: f.vault.address,
        exitCode: ProtocolErrors.UnknownRecord,
    });
    expect(
        lease.sendEmergencyReturnNft(f.bob.address, 3, { value: TEST_PAY }),
    ).toHaveFailedTx({
        to: lease.address,
        exitCode: ProtocolErrors.NotExpired,
    });
    expect(protocolNftOwner()).toEqual(lease.address);
    val runtime = f.vault.vaultRuntime().toCell().hash();
    val policy = f.vault.listingPolicy().toCell().hash();
    f.vault.sendRecoverVaultFromProof(f.owner, 4, proof, { value: TEST_PAY });
    expect(f.vault.vaultRuntime().toCell().hash()).toEqual(runtime);
    expect(f.vault.listingPolicy().toCell().hash()).toEqual(policy);
    testing.setNow(identity.emergencyReturnAt());
    lease.sendEmergencyReturnNft(f.alice.address, 5, { value: TEST_PAY });
    vaultRecoveryFinish(f);
    f.vault.sendRecoverVaultFromProof(f.owner, 6, proof, { value: TEST_PAY });
    lease.sendEmergencyReturnNft(f.bob.address, 7, { value: TEST_PAY });
    expect(protocolNftOwner()).toEqual(f.owner);
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
    independentRecoveryNoFactory(f);
}

get fun `test independent recovery rejects unauthorized altered and mutable factory proofs`() {
    val f = protocolSetup();
    val lease = protocolStart(f, f.alice.address, 960010);
    val proof = independentRecoveryFactoryProof(f);
    val runtime = f.vault.vaultRuntime().toCell().hash();
    val money = f.vault.vaultMoney().toCell().hash();
    val policy = f.vault.listingPolicy().toCell().hash();
    val child = lease.leaseState().toCell().hash();
    expect(
        f.vault.sendRecoverVaultFromProof(f.owner, 1, proof, { value: accountingBudget() - 1 }),
    ).toHaveFailedTx({
        to: f.vault.address,
        exitCode: ProtocolErrors.InsufficientBudget,
    });
    var role = 0;
    repeat (2) {
        val sender = role == 0 ? f.alice.address : f.bob.address;
        expect(
            f.vault.sendRecoverVaultFromProof(sender, 2, proof, { value: TEST_PAY }),
        ).toHaveFailedTx({
            to: f.vault.address,
            exitCode: ProtocolErrors.Unauthorized,
        });
        role += 1;
    }
    val mutable = storageRecoverySnapshot(f.factory.address);
    var index = 0;
    repeat (5) {
        var invalid = proof;
        if (index == 0) {
            invalid = mutable;
        }
        if (index == 1) {
            invalid.code = createEmptyCell();
        }
        if (index == 2) {
            invalid.data = createEmptyCell();
        }
        if (index == 3) {
            var cfg = f.factory.factoryInfo();
            cfg.leaseCode = createEmptyCell();
            invalid.data = FactoryStorage { config: cfg.toCell() }.toCell();
        }
        if (index == 4) {
            invalid.library = createEmptyCell();
        }
        expect(
            f.vault.sendRecoverVaultFromProof(f.owner, 3, invalid, { value: TEST_PAY }),
        ).toHaveFailedTx({
            to: f.vault.address,
            exitCode: ProtocolErrors.InvalidIdentity,
        });
        expect(f.vault.vaultRuntime().toCell().hash()).toEqual(runtime);
        expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
        expect(f.vault.listingPolicy().toCell().hash()).toEqual(policy);
        expect(lease.leaseState().toCell().hash()).toEqual(child);
        expect(protocolNftOwner()).toEqual(lease.address);
        index += 1;
    }
    f.vault.sendRecoverVaultFromProof(f.owner, 4, proof, { value: TEST_PAY });
    expect(f.vault.vaultRuntime().toCell().hash()).toEqual(runtime);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    expect(f.vault.listingPolicy().toCell().hash()).toEqual(policy);
    expect(protocolNftOwner()).toEqual(lease.address);
}

get fun `test independent recovery proof binds deployed vault code configuration and initial address`() {
    val f = protocolSetup();
    val proof = independentRecoveryFactoryProof(f);
    val boot = f.factory.vaultRecord(vaultId(f.vault.vaultIdentity()))!.boot.load();
    var index = 0;
    repeat (3) {
        var invalidBoot = boot;
        var cfg = boot.config.load();
        if (index == 0) {
            cfg.leaseCode = createEmptyCell();
        }
        if (index == 1) {
            cfg.networkId = 0;
        }
        if (index == 2) {
            cfg.version = 2;
        }
        invalidBoot.config = cfg.toCell();
        val clone = RentalVault.fromStorage(invalidBoot);
        prepareProtocolAccount(clone.address);
        clone.deploy(f.bob.address, { value: TEST_PAY });
        expect(
            clone.sendRecoverVaultFromProof(f.owner, 1, proof, { value: TEST_PAY }),
        ).toHaveFailedTx({
            to: clone.address,
            exitCode: ProtocolErrors.InvalidIdentity,
        });
        expect(clone.vaultRuntime().factoryConfirmed).toBeFalse();
        index += 1;
    }
    val forged = VaultState {
        boot: boot.toCell(),
        policy: boot.policy,
        runtime: VaultRuntime {}.toCell(),
        money: VaultMoney {}.toCell(),
    };
    val arbitrary = AutoDeployAddress {
        stateInit: { code: build("RentalVault"), data: forged.toCell() },
    };
    val clone = RentalVault.fromAddress(arbitrary.calculateAddress());
    prepareProtocolAccount(clone.address);
    net.send(
        f.bob.address,
        createMessage({ dest: arbitrary, value: TEST_PAY, bounce: BounceMode.NoBounce }),
    );
    expect(
        clone.sendRecoverVaultFromProof(f.owner, 2, proof, { value: TEST_PAY }),
    ).toHaveFailedTx({
        to: clone.address,
        exitCode: ProtocolErrors.InvalidIdentity,
    });
    expect(clone.vaultRuntime().factoryConfirmed).toBeFalse();
    expect(protocolNftOwner()).toEqual(f.vault.address);
}

get fun `test independent recovery triple deletion allows new rentals without live factory or redeposit`() {
    val f = protocolSetup();
    val old = protocolStart(f, f.alice.address, 960020);
    val identity = old.leaseIdentity();
    val boot = f.factory.vaultRecord(vaultId(f.vault.vaultIdentity()))!.boot.load();
    val proof = independentRecoveryFactoryProof(f);
    storageRecoveryDeleteAccount(f.bob.address, f.vault.address, 120, 100000000);
    storageRecoveryDeleteAccount(f.bob.address, old.address, 120, 100000000);
    storageRecoveryDeleteAccount(f.bob.address, f.factory.address, 120, 1000000000);
    independentRecoveryRecreate(f, boot, identity);
    f.vault.sendRecoverVaultFromProof(f.owner, 1, proof, { value: TEST_PAY });
    testing.setNow(identity.emergencyReturnAt());
    old.sendEmergencyReturnNft(f.bob.address, 2, { value: TEST_PAY });
    f.vault.sendRecoverVault(f.bob.address, 3, { value: TEST_PAY });
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    expectRejectedRentUnchanged(f, protocolRent(f, 960021).toCell());
    f
        .vault
        .sendUpdateTerms(
            f.owner,
            4,
            f.vault.listingPolicy().revision,
            2 * PROTOCOL_PRICE,
            1,
            1,
            DiscountSchedule {},
            { value: TEST_PAY },
        );
    f
        .vault
        .sendSetAutoRelist(
            f.owner,
            5,
            f.vault.listingPolicy().revision,
            true,
            { value: TEST_PAY },
        );
    val current = protocolStart(f, f.bob.address, 960022);
    expect(current.address).toNotEqual(old.address);
    val runtime = f.vault.vaultRuntime().toCell().hash();
    val policy = f.vault.listingPolicy().toCell().hash();
    val money = f.vault.vaultMoney().toCell().hash();
    f.vault.sendRecoverVaultFromProof(f.owner, 6, proof, { value: TEST_PAY });
    expect(f.vault.vaultRuntime().toCell().hash()).toEqual(runtime);
    expect(f.vault.listingPolicy().toCell().hash()).toEqual(policy);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    expect(protocolNftOwner()).toEqual(current.address);
    protocolFinish(f, current);
    expect(
        f.vault.sendWithdrawProfit(f.alice.address, 7, { value: TEST_PAY }),
    ).toHaveTx({
        from: f.vault.address,
        to: f.owner,
        value: 2 * PROTOCOL_OWNER_PRICE,
    });
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
    f
        .vault
        .sendWithdrawNft(
            f.owner,
            8,
            f.vault.listingPolicy().revision,
            { value: TEST_PAY },
        );
    expect(protocolNftOwner()).toEqual(f.owner);
    independentRecoveryNoFactory(f);
}

get fun `test recovery adversarial reordered restoration messages remain retryable without early return`() {
    val f = protocolSetup(false);
    val lease = protocolStart(f, f.alice.address, 970001);
    val original = lease.leaseState();
    val money = f.vault.vaultMoney().toCell().hash();
    storageRecoveryDeleteAccount(f.bob.address, lease.address, 120, 100000000);
    val cursor = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: f.vault.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: RecoverLease {
                queryId: 1,
                sequence: 1,
            },
        }),
    );
    val root = cursor.executeN(1);
    val prepare = root.at(0).outMessages.get(0);
    val restore = root.at(0).outMessages.get(1);
    cursor.close();
    testing.processSingleTraceStep(f.vault.address, OutMessage { messageCell: restore });
    testing.processSingleTraceStep(f.vault.address, OutMessage { messageCell: prepare });
    f.vault.sendRecoverLease(f.bob.address, 2, 1, { value: TEST_PAY });
    expect(lease.leaseState().phase).toEqual(LeasePhase.Active);
    expect(lease.leaseState().startedAt).toEqual(original.startedAt);
    expect(lease.leaseState().expiresAt).toEqual(original.expiresAt);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    expect(protocolNftOwner()).toEqual(lease.address);
    expect(
        lease.sendEmergencyReturnNft(f.bob.address, 3, { value: TEST_PAY }),
    ).toHaveFailedTx({
        to: lease.address,
        exitCode: ProtocolErrors.NotExpired,
    });
    protocolFinish(f, lease);
    storageRecoveryPayAndWithdraw(f);
}

get fun `test recovery adversarial repeated commands preserve exact owner and renter reserves`() {
    val f = protocolSetup();
    adversarialAbort(f, f.alice.address, 970010);
    val lease = protocolStart(f, f.bob.address, 970011);
    val identity = lease.leaseIdentity();
    val key = vaultId(f.vault.vaultIdentity());
    val protected = PROTOCOL_PRICE + PROTOCOL_OWNER_PRICE + P_RESERVE;
    setRefundTestBalance(f.vault.address, protected);
    val money = f.vault.vaultMoney().toCell().hash();
    var index = 0;
    repeat (3) {
        expect(
            f.vault.sendRecoverLease(f.alice.address, 1, 2, { value: TEST_PAY }),
        ).toHaveSuccessfulTx<RestoreLease>({
            to: lease.address,
        });
        expect(testing.getAccountBalance(f.vault.address) >= protected).toBeTrue();
        expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
        expect(protocolNftOwner()).toEqual(lease.address);
        index += 1;
    }
    testing.setNow(identity.emergencyReturnAt());
    f
        .factory
        .sendRecoverRentalNft(
            f.alice.address,
            2,
            key,
            identity,
            { value: recoveryBudget(protocolFeeConfig()) },
        );
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    expect(testing.getAccountBalance(f.vault.address) >= protected).toBeTrue();
    expect(
        f.vault.sendClaimRefund(f.bob.address, 3, f.alice.address, { value: TEST_PAY }),
    ).toHaveTx({
        from: f.vault.address,
        to: f.alice.address,
        value: PROTOCOL_PRICE,
    });
    storageRecoveryPayAndWithdraw(f);
}

get fun `test recovery adversarial forwarding fees cannot reduce recovery messages below their budgets`() {
    val f = protocolSetup();
    val lease = protocolStart(f, f.alice.address, 970020);
    val identity = lease.leaseIdentity();
    val key = vaultId(f.vault.vaultIdentity());
    storageRecoveryDeleteAccount(f.bob.address, f.vault.address, 120, 100000000);
    storageRecoveryDeleteAccount(f.bob.address, lease.address, 120, 100000000);
    testing.setNow(identity.emergencyReturnAt());
    storageRecoveryTopUp(f.bob.address, f.factory.address, grams("2"));
    storageRecoveryTopUp(f.bob.address, PROTOCOL_NFT, grams("2"));
    val original = testing.getConfig();
    var expensive = original;
    var forwarding = expensive.getMsgForwardPrices(BASECHAIN);
    forwarding.lumpPrice = grams("0.07") as uint64;
    expensive.setMsgForwardPrices(forwarding, BASECHAIN);
    expect(testing.setConfig(expensive)).toBeTrue();
    expect(
        f
            .factory
            .sendRecoverRentalNft(
                f.bob.address,
                1,
                key,
                identity,
                { value: recoveryBudget(protocolFeeConfig()) },
            ),
    ).toHaveSuccessfulTx<EmergencyReturnNft>({ to: lease.address });
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
    vaultRecoveryFinish(f);
    expect(testing.setConfig(original)).toBeTrue();
}

get fun `test recovery adversarial maximum uint32 emergency deadline remains recoverable at boundary`() {
    val f = protocolSetup();
    val days = (0xffffffff - blockchain.now() - P_START_TIMEOUT) / P_SECONDS_PER_DAY;
    testing.setNow(0xffffffff - P_START_TIMEOUT - days * P_SECONDS_PER_DAY);
    f
        .vault
        .sendUpdateTerms(
            f.owner,
            1,
            f.vault.listingPolicy().revision,
            1,
            days,
            days,
            {},
        );
    val lease = protocolStart(f, f.alice.address, 970030);
    val identity = lease.leaseIdentity();
    val key = vaultId(f.vault.vaultIdentity());
    expect(identity.emergencyReturnAt()).toEqual(0xffffffff);
    storageRecoveryTopUp(f.bob.address, f.factory.address, grams("2"));
    storageRecoveryTopUp(f.bob.address, f.vault.address, grams("2"));
    storageRecoveryTopUp(f.bob.address, lease.address, grams("2"));
    storageRecoveryTopUp(f.bob.address, PROTOCOL_NFT, grams("2"));
    testing.setNow(0xfffffffe);
    expect(
        f
            .factory
            .sendRecoverRentalNft(
                f.bob.address,
                2,
                key,
                identity,
                { value: recoveryBudget(protocolFeeConfig()) },
            ),
    ).toHaveFailedTx({ to: f.factory.address, exitCode: ProtocolErrors.NotExpired });
    testing.setNow(0xffffffff);
    expect(
        f
            .factory
            .sendRecoverRentalNft(
                f.bob.address,
                3,
                key,
                identity,
                { value: recoveryBudget(protocolFeeConfig()) },
            ),
    ).toHaveSuccessfulTx<EmergencyReturnNft>({ to: lease.address });
    expectProtocolLeaseDeleted(lease);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    storageRecoveryPayAndWithdraw(f, days as coins);
}

get fun `test recovery adversarial known restoration remains funded with higher forwarding fees`() {
    val f = protocolSetup(false);
    val lease = protocolStart(f, f.alice.address, 970040);
    storageRecoveryDeleteAccount(f.bob.address, lease.address, 120, 100000000);
    storageRecoveryTopUp(f.bob.address, f.vault.address, grams("2"));
    storageRecoveryTopUp(f.bob.address, PROTOCOL_NFT, grams("2"));
    testing.setNow(PROTOCOL_NOW + PROTOCOL_DURATION);
    val original = testing.getConfig();
    var expensive = original;
    var forwarding = expensive.getMsgForwardPrices(BASECHAIN);
    forwarding.lumpPrice = grams("0.04") as uint64;
    expensive.setMsgForwardPrices(forwarding, BASECHAIN);
    expect(testing.setConfig(expensive)).toBeTrue();
    f.vault.sendRecoverLease(f.bob.address, 1, 1, { value: f.vault.minimumValue(0x5256000a, 0) });
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    val repeated = f
        .vault
        .sendRecoverLease(f.bob.address, 2, 1, { value: f.vault.minimumValue(0x5256000a, 0) });
    expect(repeated).toHaveSuccessfulTx<RestoreLease>({
        to: lease.address,
    });
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expectProtocolLeaseDeleted(lease);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    storageRecoveryPayAndWithdraw(f);
    expect(testing.setConfig(original)).toBeTrue();
}

get fun `test recovery adversarial delayed owner command cannot reopen recreated listing at old price`() {
    val f = protocolSetup(false);
    val lease = protocolStart(f, f.alice.address, 970050);
    val key = vaultId(f.vault.vaultIdentity());
    f
        .vault
        .sendUpdateTerms(
            f.owner,
            1,
            f.vault.listingPolicy().revision,
            2 * PROTOCOL_PRICE,
            1,
            1,
            DiscountSchedule {},
            { value: TEST_PAY },
        );
    protocolFinish(f, lease);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    expect(f.vault.listingPolicy().pricePerDay).toEqual(2 * PROTOCOL_PRICE);
    val oldRevision = f.vault.listingPolicy().revision;
    val delayed = SetAutoRelist {
        queryId: 2,
        revision: oldRevision,
        enabled: true,
    };
    storageRecoveryDeleteAccount(f.bob.address, f.vault.address, 120, 100000000);
    f
        .factory
        .sendRetryCreateVault(f.bob.address, 3, key, { value: createBudget(protocolFeeConfig()) });
    expect(f.vault.listingPolicy().pricePerDay).toEqual(PROTOCOL_PRICE);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    expect(
        f.vault.sendAny(f.owner, delayed.toCell(), { value: TEST_PAY }),
    ).toHaveFailedTx({
        to: f.vault.address,
        exitCode: ProtocolErrors.InvalidRevision,
    });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    expect(f.vault.listingPolicy().autoRelist).toBeFalse();
    expect(protocolNftOwner()).toEqual(f.vault.address);
}

get fun `test recovery adversarial idempotent creation retry also uses safe paused recovery`() {
    val f = protocolSetup();
    val lease = protocolStart(f, f.alice.address, 970060);
    val key = vaultId(f.vault.vaultIdentity());
    f
        .vault
        .sendUpdateTerms(
            f.owner,
            1,
            f.vault.listingPolicy().revision,
            2 * PROTOCOL_PRICE,
            1,
            1,
            DiscountSchedule {},
            { value: TEST_PAY },
        );
    f
        .vault
        .sendSetAutoRelist(
            f.owner,
            2,
            f.vault.listingPolicy().revision,
            false,
            { value: TEST_PAY },
        );
    protocolFinish(f, lease);
    val previous = f.vault.listingPolicy().revision;
    storageRecoveryDeleteAccount(f.bob.address, f.vault.address, 120, 100000000);
    expect(f.create.validUntil < blockchain.now()).toBeTrue();
    f.factory.sendAny(f.owner, f.create.toCell(), { value: createBudget(protocolFeeConfig()) });
    f.factory.sendAny(f.owner, f.create.toCell(), { value: createBudget(protocolFeeConfig()) });
    expect(f.factory.vaultRecord(key)!.ready).toBeTrue();
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    expect(f.vault.listingPolicy().autoRelist).toBeFalse();
    expect(f.vault.listingPolicy().revision > previous).toBeTrue();
    f.vault.sendRecoverVault(f.bob.address, 3, { value: TEST_PAY });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    expectRejectedRentUnchanged(f, protocolRent(f, 970061).toCell());
    f
        .vault
        .sendWithdrawNft(
            f.owner,
            4,
            f.vault.listingPolicy().revision,
            { value: TEST_PAY },
        );
    expect(protocolNftOwner()).toEqual(f.owner);
}

get fun `test recovery adversarial proof recovery cannot reuse old owner command revisions`() {
    val f = protocolSetup(false);
    val lease = protocolStart(f, f.alice.address, 970070);
    val identity = lease.leaseIdentity();
    val boot = f.factory.vaultRecord(vaultId(f.vault.vaultIdentity()))!.boot.load();
    val proof = independentRecoveryFactoryProof(f);
    f
        .vault
        .sendUpdateTerms(
            f.owner,
            1,
            f.vault.listingPolicy().revision,
            2 * PROTOCOL_PRICE,
            1,
            1,
            DiscountSchedule {},
            { value: TEST_PAY },
        );
    val oldRevision = f.vault.listingPolicy().revision;
    val delayed = SetAutoRelist {
        queryId: 2,
        revision: oldRevision,
        enabled: true,
    };
    storageRecoveryDeleteAccount(f.bob.address, f.vault.address, 120, 100000000);
    storageRecoveryDeleteAccount(f.bob.address, lease.address, 120, 100000000);
    storageRecoveryDeleteAccount(f.bob.address, f.factory.address, 120, 1000000000);
    independentRecoveryRecreate(f, boot, identity);
    f.vault.sendRecoverVaultFromProof(f.owner, 3, proof, { value: TEST_PAY });
    expect(f.vault.listingPolicy().revision > oldRevision).toBeTrue();
    expect(
        f.vault.sendAny(f.owner, delayed.toCell(), { value: TEST_PAY }),
    ).toHaveFailedTx({
        to: f.vault.address,
        exitCode: ProtocolErrors.InvalidRevision,
    });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    expect(f.vault.listingPolicy().autoRelist).toBeFalse();
    testing.setNow(identity.emergencyReturnAt());
    lease.sendEmergencyReturnNft(f.bob.address, 4, { value: TEST_PAY });
    vaultRecoveryFinish(f);
    independentRecoveryNoFactory(f);
}

get fun `test recovery adversarial stale checkpoint cannot reactivate a historical lease without replies`() {
    val f = protocolSetup();
    val lease = protocolStart(f, f.alice.address, 970080);
    val checkpoint = recoveryCheckpoint(f, 1);
    protocolFinish(f, lease);
    val money = f.vault.vaultMoney().toCell().hash();
    val recovery = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: f.vault.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: RecoverLease {
                queryId: 1,
                sequence: 1,
            },
        }),
    );
    recovery.executeTill<RestoreLease>({ to: lease.address });
    recovery.close();
    val cursor = testing.createTraceIterationCursor(
        f.vault.address,
        createMessage({
            dest: lease.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: checkpoint,
        }),
    );
    expect(cursor.executeN(1)).toHaveSuccessfulTx<RestoreLease>({ to: lease.address });
    cursor.close();
    expect(lease.leaseState().phase).toEqual(LeasePhase.Returning);
    expect(lease.leaseState().pendingQuery >> 56).toEqual(2);
    expect(lease.leaseState().startedAt).toEqual(checkpoint.startedAt);
    expect(lease.leaseState().expiresAt).toEqual(checkpoint.expiresAt);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    f.vault.sendRecoverLease(f.bob.address, 2, 1, { value: TEST_PAY });
    expectProtocolLeaseDeleted(lease);
    storageRecoveryPayAndWithdraw(f);
}

fun metadataLowgasCreation(index: int) {
    val f = protocolSetup(false, false, false);
    setRefundTestBalance(f.factory.address, P_RESERVE);
    val original = testing.getConfig();
    var expensive = original;
    var forwarding = expensive.getMsgForwardPrices(BASECHAIN);
    forwarding.lumpPrice = (index * grams("0.05")) as uint64;
    expensive.setMsgForwardPrices(forwarding, BASECHAIN);
    expect(testing.setConfig(expensive)).toBeTrue();
    val attempt = f
        .factory
        .sendAny(f.owner, f.create.toCell(), { value: createBudget(protocolFeeConfig()) });
    expect(protocolNftOwner()).toEqual(f.owner);
    println(
        "creation forwarding={} outMessages={}",
        forwarding.lumpPrice,
        attempt.at(0).outMessages.size(),
    );
    if (index == 3) {
        expect(attempt).toHaveSuccessfulTx<CreateVault>({ to: f.factory.address });
        val key = vaultId(VaultIdentity {
            factory: f.factory.address,
            owner: f.owner,
            nft: f.nft,
            nonce: 1,
        });
        expect(f.factory.vaultRecord(key)!.ready).toBeTrue();
        expect(testing.getAccountBalance(f.factory.address)).toEqual(P_RESERVE);
        expect(attempt).toHaveTx({ from: f.factory.address, to: f.owner, success: true });
    }
    expect(testing.setConfig(original)).toBeTrue();
    storageRecoveryTopUp(f.bob.address, f.factory.address, grams("1"));
    expect(
        f.factory.sendAny(f.owner, f.create.toCell(), { value: grams("1") }),
    ).toHaveSuccessfulTx<EnsureVault>({ to: f.vault.address });
    protocolMoveNft(f.owner, f.vault.address, emptyProtocolPayload());
    f.vault.sendRecoverVault(f.bob.address, 1, { value: TEST_PAY });
    if (f.vault.vaultRuntime().phase == VaultPhase.Paused) {
        f.vault.sendPublishListing(f.owner, 2, f.vault.listingPolicy().revision);
    }
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Ready);
    val lease = protocolStart(f, f.alice.address, (980000 + index) as uint256);
    protocolFinish(f, lease);
    storageRecoveryPayAndWithdraw(f);
}

get fun `test metadata fee aware creation follows current tariffs without NFT deposit case 0`() {
    metadataLowgasCreation(0);
}

get fun `test metadata fee aware creation follows current tariffs without NFT deposit case 1`() {
    metadataLowgasCreation(1);
}

get fun `test metadata fee aware creation follows current tariffs without NFT deposit case 2`() {
    metadataLowgasCreation(2);
}

get fun `test metadata fee aware creation follows current tariffs without NFT deposit case 3`() {
    metadataLowgasCreation(3);
}

get fun `test metadata lowgas vault boot topups preserve recovery and creditor authority`() {
    val f = protocolSetup(false, false, false);
    val cursor = testing.createTraceIterationCursor(
        f.owner,
        createMessage({
            dest: f.factory.address,
            value: createBudget(protocolFeeConfig()),
            bounce: BounceMode.NoBounce,
            body: f.create,
        }),
    );
    cursor.executeN(1);
    cursor.close();
    val identity = VaultIdentity {
        factory: f.factory.address,
        owner: f.owner,
        nft: f.nft,
        nonce: 1,
    };
    val boot = f.factory.vaultRecord(vaultId(identity))!.boot.load();
    expect(
        net.send(
            f.factory.address,
            createMessage({ dest: vaultDeployment(
                    boot,
                    build("RentalVault"),
                ), value: grams("0.005"), bounce: BounceMode.NoBounce }),
        ),
    ).toHaveSuccessfulDeploy({ to: f.vault.address });
    expect(f.vault.vaultRuntime().factoryConfirmed).toBeFalse();
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    setRefundTestBalance(f.vault.address, 0);
    storageRecoveryTopUp(f.bob.address, f.vault.address, 1);
    expect(f.vault.vaultRuntime().factoryConfirmed).toBeFalse();
    storageRecoveryTopUp(f.bob.address, f.vault.address, grams("0.5"));
    f
        .factory
        .sendRetryCreateVault(
            f.bob.address,
            1,
            vaultId(identity),
            { value: createBudget(protocolFeeConfig()) },
        );
    expect(f.vault.vaultRuntime().factoryConfirmed).toBeTrue();
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    protocolMoveNft(f.owner, f.vault.address, emptyProtocolPayload());
    f.vault.sendPublishListing(f.owner, 2, f.vault.listingPolicy().revision);
    val lease = protocolStart(f, f.alice.address, 980010);
    protocolFinish(f, lease);
    storageRecoveryPayAndWithdraw(f);
}

get fun `test metadata lowgas lease boot and delayed custody response return NFT and refund once`() {
    val f = protocolSetup();
    val request = protocolRent(f, 980020);
    val lease = predictedProtocolLease(f, request, f.alice.address);
    val cursor = testing.createTraceIterationCursor(
        f.alice.address,
        createMessage({
            dest: f.vault.address,
            value: PROTOCOL_PRICE + rentBudget(build("RentalLease")),
            bounce: BounceMode.NoBounce,
            body: request,
        }),
    );
    cursor.executeN(1);
    cursor.close();
    val cycle = f.vault.vaultRuntime().current!.load();
    expect(
        net.send(
            f.vault.address,
            createMessage({ dest: leaseDeployment(
                    cycle.identity,
                    build("RentalLease"),
                ), value: grams("0.005"), bounce: BounceMode.NoBounce }),
        ),
    ).toHaveSuccessfulDeploy({ to: lease.address });
    expect(lease.leaseState().initialized).toBeFalse();
    setRefundTestBalance(lease.address, 0);
    storageRecoveryTopUp(f.bob.address, lease.address, 1);
    expect(lease.leaseState().initialized).toBeFalse();
    storageRecoveryTopUp(f.bob.address, lease.address, grams("0.5"));
    val retry = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: f.vault.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: RetryCycle { queryId: 1 },
        }),
    );
    val steps = retry.executeTill<NftOwnershipAssigned>({ to: lease.address });
    val probe = steps.at(steps.size() - 1).outMessages.get(0);
    retry.close();
    expect(protocolNftOwner()).toEqual(lease.address);
    setRefundTestBalance(lease.address, 0);
    testing.setNow(cycle.startDeadline);
    val failed = net.send(lease.address, OutMessage { messageCell: probe });
    expect(failed).toHaveTx({ to: lease.address, success: false });
    expect(f.vault.vaultMoney().lockedRent).toEqual(PROTOCOL_PRICE);
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    storageRecoveryTopUp(f.bob.address, lease.address, grams("0.5"));
    f.vault.sendRetryCycle(f.bob.address, 2, { value: TEST_PAY });
    f.vault.sendRecoverVault(f.bob.address, 3, { value: TEST_PAY });
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expectProtocolLeaseDeleted(lease);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
    expect(f.vault.vaultRuntime().usedProofKeys.exists(980020)).toBeTrue();
    val reused = protocolRent(f, 980020);
    expectRejectedRentUnchanged(f, reused.toCell());
    expect(
        f.vault.sendClaimRefund(f.bob.address, 4, f.alice.address, { value: TEST_PAY }),
    ).toHaveTx({ from: f.vault.address, to: f.alice.address, value: PROTOCOL_PRICE });
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
    f
        .vault
        .sendWithdrawNft(
            f.owner,
            5,
            f.vault.listingPolicy().revision,
            { value: TEST_PAY },
        );
    expect(protocolNftOwner()).toEqual(f.owner);
}

fun metadataLowgasReturn(index: int) {
    val f = protocolSetup(false);
    adversarialAbort(f, f.alice.address, (980030 + 2 * index) as uint256);
    f.vault.sendPublishListing(f.owner, 1, f.vault.listingPolicy().revision);
    val lease = protocolStart(f, f.bob.address, (980031 + 2 * index) as uint256);
    val protected = 2 * PROTOCOL_PRICE + P_RESERVE;
    setRefundTestBalance(f.vault.address, protected);
    setRefundTestBalance(lease.address, 0);
    testing.setNow(lease.leaseState().expiresAt);
    val amount = index == 0 ? (1 as coins) : (index == 1 ? grams("0.001") : grams("0.02"));
    expect(
        lease.sendFinishLease(f.alice.address, 2, { value: amount }),
    ).toHaveTx({ to: lease.address, success: false });
    expect(protocolNftOwner()).toEqual(lease.address);
    expect(lease.leaseState().phase).toEqual(LeasePhase.Active);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
    storageRecoveryTopUp(f.alice.address, lease.address, grams("0.5"));
    lease.sendFinishLease(f.alice.address, 3, { value: TEST_PAY });
    f.vault.sendRetryCycle(f.alice.address, 4, { value: TEST_PAY });
    if (f.vault.vaultRuntime().current != null) {
        f.vault.sendRecoverVault(f.alice.address, 5, { value: TEST_PAY });
    }
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
    setRefundTestBalance(f.vault.address, 2 * PROTOCOL_PRICE);
    val failedPay = f.vault.sendWithdrawProfit(f.alice.address, 6, { value: 1 });
    expect(failedPay).toHaveTx({ to: f.vault.address, success: false });
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
    storageRecoveryTopUp(f.alice.address, f.vault.address, grams("0.5"));
    expect(
        f.vault.sendClaimRefund(f.bob.address, 7, f.alice.address, { value: TEST_PAY }),
    ).toHaveTx({ from: f.vault.address, to: f.alice.address, value: PROTOCOL_PRICE });
    storageRecoveryPayAndWithdraw(f);
}

get fun `test metadata lowgas return probes and payouts recover with both creditors protected case 0`() {
    metadataLowgasReturn(0);
}

get fun `test metadata lowgas return probes and payouts recover with both creditors protected case 1`() {
    metadataLowgasReturn(1);
}

get fun `test metadata lowgas return probes and payouts recover with both creditors protected case 2`() {
    metadataLowgasReturn(2);
}

get fun `test metadata lowgas lost return notification and stale excess preserve both creditors`() {
    val f = protocolSetup();
    adversarialAbort(f, f.alice.address, 980050);
    val lease = protocolStart(f, f.bob.address, 980051);
    testing.setNow(lease.leaseState().expiresAt);
    val cursor = testing.createTraceIterationCursor(
        f.alice.address,
        createMessage({
            dest: lease.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: FinishLease { queryId: 1 },
        }),
    );
    val roots = cursor.executeN(1);
    val report = roots.at(0).outMessages.get(1);
    val nftSteps = cursor.executeTill<NftTransfer>({ to: PROTOCOL_NFT });
    val excess = nftSteps.at(nftSteps.size() - 1).outMessages.get(1);
    cursor.close();
    expect(protocolNftOwner()).toEqual(f.vault.address);
    net.send(lease.address, OutMessage { messageCell: report });
    expect(f.vault.cycleReceipt(2)!.returned).toBeFalse();
    val protected = PROTOCOL_PRICE + PROTOCOL_OWNER_PRICE + P_RESERVE;
    setRefundTestBalance(f.vault.address, protected);
    val money = f.vault.vaultMoney().toCell().hash();
    expect(f.vault.sendRecoverVault(f.alice.address, 2, { value: 1 })).toHaveTx({ to: f
            .vault
            .address, success: false });
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    storageRecoveryTopUp(f.alice.address, f.vault.address, grams("0.5"));
    f.vault.sendRecoverVault(f.alice.address, 3, { value: TEST_PAY });
    expect(f.vault.cycleReceipt(2)!.returned).toBeTrue();
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    expect(testing.getAccountBalance(f.vault.address) >= protected).toBeTrue();
    val next = protocolStart(f, f.bob.address, 980052);
    net.send(PROTOCOL_NFT, OutMessage { messageCell: excess });
    expect(next.leaseState().phase).toEqual(LeasePhase.Active);
    expect(protocolNftOwner()).toEqual(next.address);
    expect(f.vault.vaultMoney().ownerDue).toEqual(2 * PROTOCOL_OWNER_PRICE);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
    protocolFinish(f, next);
    expect(
        f.vault.sendClaimRefund(f.bob.address, 4, f.alice.address, { value: TEST_PAY }),
    ).toHaveTx({ from: f.vault.address, to: f.alice.address, value: PROTOCOL_PRICE });
    expect(
        f.vault.sendWithdrawProfit(f.alice.address, 5, { value: TEST_PAY }),
    ).toHaveTx({ from: f.vault.address, to: f.owner, value: 2 * PROTOCOL_OWNER_PRICE });
    expect(
        f.vault.vaultMoney().ownerDue + f.vault.vaultMoney().lockedRent +
            f.vault.vaultMoney().totalRefunds,
    ).toEqual(0);
    f
        .vault
        .sendWithdrawNft(
            f.owner,
            6,
            f.vault.listingPolicy().revision,
            { value: TEST_PAY },
        );
    expect(protocolNftOwner()).toEqual(f.owner);
}

get fun `test stale creation quote refunds nonbounce payment before allocation then retries at current tariffs`() {
    val f = protocolSetup(false, false, false);
    setRefundTestBalance(f.factory.address, P_RESERVE);
    val quoted = createBudget(protocolFeeConfig());
    val original = testing.getConfig();
    var expensive = original;
    var forwarding = expensive.getMsgForwardPrices(BASECHAIN);
    forwarding.lumpPrice = grams("0.03") as uint64;
    expensive.setMsgForwardPrices(forwarding, BASECHAIN);
    expect(testing.setConfig(expensive)).toBeTrue();
    val failed = f
        .factory
        .sendAny(
            f.owner,
            f.create.toCell(),
            { value: quoted, bounce: false },
        );
    expect(failed).toHaveSuccessfulTx<CreateVault>({ to: f.factory.address });
    expect(testing.getAccountBalance(f.factory.address)).toEqual(P_RESERVE);
    val returned = failed.findTransaction({ from: f.factory.address, to: f.owner })!;
    val payment = returned.loadInMsg<PaymentComment>().info;
    assert (payment is TlbInternalMessage) throw 999;
    expect(payment.value.grams > quoted - forwarding.lumpPrice - grams("0.02")).toBeTrue();
    expect(payment.value.grams < quoted - forwarding.lumpPrice).toBeTrue();
    val key = vaultId(VaultIdentity {
        factory: f.factory.address,
        owner: f.owner,
        nft: f.nft,
        nonce: 1,
    });
    expect(f.factory.vaultRecord(key)).toEqual(null);
    expect(protocolNftOwner()).toEqual(f.owner);
    expect(testing.setConfig(original)).toBeTrue();
    expect(
        f.factory.sendAny(f.owner, f.create.toCell(), { value: createBudget(protocolFeeConfig()) }),
    ).toHaveSuccessfulDeploy({ to: f.vault.address });
    expect(
        f.vault.vaultMoney().ownerDue + f.vault.vaultMoney().lockedRent +
            f.vault.vaultMoney().totalRefunds,
    ).toEqual(0);
    protocolMoveNft(f.owner, f.vault.address, emptyProtocolPayload());
    f.vault.sendPublishListing(f.owner, 2, f.vault.listingPolicy().revision);
    val lease = protocolStart(f, f.alice.address, 980060);
    protocolFinish(f, lease);
    storageRecoveryPayAndWithdraw(f);
}

get fun `test metadata fee threshold canonical creation succeeds without extra preparation overhead`() {
    val f = protocolSetup(false, false, false);
    setRefundTestBalance(f.factory.address, P_RESERVE);
    val original = testing.getConfig();
    var expensive = original;
    var forwarding = expensive.getMsgForwardPrices(BASECHAIN);
    forwarding.lumpPrice = grams("0.1") as uint64;
    expensive.setMsgForwardPrices(forwarding, BASECHAIN);
    expect(testing.setConfig(expensive)).toBeTrue();
    val attempt = f
        .factory
        .sendAny(f.owner, f.create.toCell(), { value: createBudget(protocolFeeConfig()) });
    expect(attempt).toHaveSuccessfulTx<CreateVault>({ to: f.factory.address });
    expect(f.factory.vaultRecord(vaultId(f.vault.vaultIdentity()))).toNotEqual(null);
    expect(protocolNftOwner()).toEqual(f.owner);
    expect(testing.setConfig(original)).toBeTrue();
    storageRecoveryTopUp(f.bob.address, f.vault.address, grams("0.5"));
    protocolMoveNft(f.owner, f.vault.address, emptyProtocolPayload());
    val lease = protocolStart(f, f.alice.address, 980061);
    protocolFinish(f, lease);
    storageRecoveryPayAndWithdraw(f);
}

fun creationRefundProtectsPriorBalance(prior: coins) {
    val f = protocolSetup(false, false, false);
    setRefundTestBalance(f.factory.address, prior);
    val quoted = createBudget(protocolFeeConfig());
    val original = testing.getConfig();
    var expensive = original;
    var forwarding = expensive.getMsgForwardPrices(BASECHAIN);
    forwarding.lumpPrice = grams("0.03") as uint64;
    expensive.setMsgForwardPrices(forwarding, BASECHAIN);
    expect(testing.setConfig(expensive)).toBeTrue();
    var index = 0;
    repeat (2) {
        val caller = index == 0 ? f.owner : f.alice.address;
        var request = f.create.request.load();
        request.nonce = (100 + index) as uint64;
        val vault = RentalVault.fromAddress(f.factory.vaultAddress(caller, request));
        prepareProtocolAccount(vault.address);
        var create = f.create;
        create.request = request.toCell();
        val trace = f
            .factory
            .sendAny(
                caller,
                create.toCell(),
                { value: quoted, bounce: index == 1 },
            );
        expect(trace).toHaveSuccessfulTx<CreateVault>({ to: f.factory.address });
        val payment = trace
            .findTransaction({ from: f.factory.address, to: caller })!
            .loadInMsg<PaymentComment>()
            .info;
        assert (payment is TlbInternalMessage) throw 999;
        expect(payment.value.grams > quoted - forwarding.lumpPrice - grams("0.02")).toBeTrue();
        expect(payment.bounce).toBeFalse();
        expect(testing.getAccountBalance(f.factory.address)).toEqual(prior);
        val key = vaultId(VaultIdentity {
            factory: f.factory.address,
            owner: caller,
            nft: f.nft,
            nonce: request.nonce,
        });
        expect(f.factory.vaultRecord(key)).toEqual(null);
        expect(protocolNftOwner()).toEqual(f.owner);
        val actions = trace.at(0).allOutActions();
        expect(actions.size()).toEqual(2);
        val refund = actions.at(0);
        assert (refund is TlbOutActionSendMessage) throw 999;
        expect(refund.mode).toEqual(80);
        index += 1;
    }
    expect(testing.setConfig(original)).toBeTrue();
}

get fun `test creation refund preserves empty prior balance for both bounce modes`() {
    creationRefundProtectsPriorBalance(0);
}

get fun `test creation refund preserves deficient prior reserve for both bounce modes`() {
    creationRefundProtectsPriorBalance(grams("0.02"));
}

get fun `test creation refund cannot spend or refund prior treasury balance to any caller`() {
    creationRefundProtectsPriorBalance(grams("10"));
}

get fun `test stale recreation quote refunds payment without partially preparing the deleted vault`() {
    val f = protocolSetup(false, false);
    val key = vaultId(f.vault.vaultIdentity());
    storageRecoveryDeleteAccount(f.bob.address, f.vault.address, 120, 100000000);
    setRefundTestBalance(f.factory.address, grams("5"));
    val quoted = createBudget(protocolFeeConfig());
    val journal = f.factory.vaultRecord(key)!.toCell().hash();
    val erased = testing.getShardAccount(f.vault.address)!.toCell().hash();
    val original = testing.getConfig();
    var expensive = original;
    var forwarding = expensive.getMsgForwardPrices(BASECHAIN);
    forwarding.lumpPrice = grams("0.03") as uint64;
    expensive.setMsgForwardPrices(forwarding, BASECHAIN);
    expect(testing.setConfig(expensive)).toBeTrue();
    val trace = f.factory.sendAny(f.owner, f.create.toCell(), { value: quoted });
    expect(trace).toHaveSuccessfulTx<CreateVault>({ to: f.factory.address });
    val payment = trace
        .findTransaction({ from: f.factory.address, to: f.owner })!
        .loadInMsg<PaymentComment>()
        .info;
    assert (payment is TlbInternalMessage) throw 999;
    expect(
        payment.value.grams > quoted - forwarding.lumpPrice - grams("0.02"),
    ).toBeTrue();
    expect(
        payment.value.grams < quoted - forwarding.lumpPrice,
    ).toBeTrue();
    val desc = trace.at(0).tx.load().description.load();
    assert (desc is TlbTransOrd) throw 999;
    val storageFee = desc.storagePh.unwrap().storageFeesCollected;
    expect(testing.getAccountBalance(f.factory.address)).toEqual(grams("5") - storageFee);
    expect(f.factory.vaultRecord(key)!.toCell().hash()).toEqual(journal);
    expect(testing.getShardAccount(f.vault.address)!.toCell().hash()).toEqual(erased);
    expect(protocolNftOwner()).toEqual(f.owner);
    expect(testing.setConfig(original)).toBeTrue();
    expect(
        f.factory.sendAny(f.owner, f.create.toCell(), { value: createBudget(protocolFeeConfig()) }),
    ).toHaveSuccessfulTx<EnsureVault>({ to: f.vault.address });
    expect(f.factory.vaultRecord(key)!.ready).toBeTrue();
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    protocolMoveNft(f.owner, f.vault.address, emptyProtocolPayload());
    f.vault.sendPublishListing(f.owner, 1, f.vault.listingPolicy().revision);
    val lease = protocolStart(f, f.alice.address, 990001);
    protocolFinish(f, lease);
    storageRecoveryPayAndWithdraw(f);
}

get fun `test creation refund successful deployment refunds overpayment without funding it from treasury`() {
    val f = protocolSetup(false, false, false);
    setRefundTestBalance(f.factory.address, grams("10"));
    val trace = f.factory.sendAny(f.owner, f.create.toCell(), { value: grams("2") });
    expect(trace).toHaveSuccessfulDeploy({ to: f.vault.address });
    expect(trace).toHaveSuccessfulTx<VaultReady>({ to: f.factory.address });
    val payment = trace
        .findTransaction({
            from: f.factory.address,
            to: f.owner,
            value: fun(v: coins): bool {
                return v > grams("1");
            },
        })!
        .loadInMsg<PaymentComment>()
        .info;
    assert (payment is TlbInternalMessage) throw 999;
    expect(payment.value.grams > grams("2") - vaultSeedValue() - grams("0.02")).toBeTrue();
    expect(payment.value.grams < grams("2") - vaultSeedValue()).toBeTrue();
    expect(testing.getAccountBalance(f.factory.address) >= grams("10")).toBeTrue();
    expect(f.factory.vaultRecord(vaultId(f.vault.vaultIdentity()))!.ready).toBeTrue();
    protocolMoveNft(f.owner, f.vault.address, emptyProtocolPayload());
    val lease = protocolStart(f, f.alice.address, 990002);
    protocolFinish(f, lease);
    storageRecoveryPayAndWithdraw(f);
}

get fun `test surplus accepted rent refunds the payer and preserves preexisting operating funds`() {
    val f = protocolSetup(false);
    storageRecoveryTopUp(f.owner, f.vault.address, grams("0.7"));
    val baseline = testing.getAccountBalance(f.vault.address);
    val rent = protocolRent(f, 991001);
    val trace = f
        .vault
        .sendAny(f.alice.address, rent.toCell(), { value: PROTOCOL_PRICE + grams("2") });
    expect(trace).toHaveSuccessfulTx<LeaseReport>({ to: f.vault.address });
    expect(trace).toHaveTx({ from: f.feeRelay.address, to: f.fees.address, value: PROTOCOL_FEE });
    val refund = trace.findTransaction({ from: f.vault.address, to: f.alice.address })!;
    val payment = refund.loadInMsg<PaymentComment>().info;
    assert (payment is TlbInternalMessage) throw 999;
    expect(
        payment.value.grams > grams("2") - leaseSeedValue() - startValue() - grams("0.02"),
    ).toBeTrue();
    expect(payment.value.grams < grams("2") - leaseSeedValue() - startValue()).toBeTrue();
    expect(payment.bounce).toBeFalse();
    val cycle = f.vault.vaultRuntime().current!.load();
    expect(cycle.gasBaseline <= baseline).toBeTrue();
    expect(cycle.gasBaseline > baseline - grams("0.001")).toBeTrue();
    val lease = RentalLease.fromAddress(cycle.lease);
    val finish = protocolFinish(f, lease);
    expect(confirmationCount(finish, f, lease)).toEqual(1);
    expect(
        finish.findTransaction({ from: lease.address, to: f.vault.address, bounced: true }),
    ).toEqual(null);
    expect(testing.getAccountBalance(f.vault.address)).toEqual(
        PROTOCOL_OWNER_PRICE + cycle.gasBaseline,
    );
    storageRecoveryPayAndWithdraw(f);
}

get fun `test surplus claims use immutable beneficiaries and cannot interrupt an active rental`() {
    val f = protocolSetup(false, false);
    storageRecoveryTopUp(f.owner, f.vault.address, grams("0.3"));
    expect(f.vault.sendClaimVaultSurplus(f.owner, 1)).toHaveSuccessfulTx({
        from: f.vault.address,
        to: f.owner,
    });
    expect(testing.getAccountBalance(f.vault.address)).toEqual(P_RESERVE);
    expect(protocolNftOwner()).toEqual(f.owner);
    protocolMoveNft(f.owner, f.vault.address, emptyProtocolPayload(), nftForwardValue());
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Ready);
    storageRecoveryTopUp(f.owner, f.vault.address, grams("0.3"));
    expect(f.vault.sendClaimVaultSurplus(f.owner, 2)).toHaveSuccessfulTx({
        from: f.vault.address,
        to: f.owner,
    });
    expect(testing.getAccountBalance(f.vault.address)).toEqual(P_RESERVE);
    expect(f.factory.sendClaimFactorySurplus(f.bob.address, 1)).toHaveFailedTx({
        to: f.factory.address,
        exitCode: ProtocolErrors.Unauthorized,
    });
    val factoryClaim = f.factory.sendClaimFactorySurplus(f.alice.address, 2);
    expect(factoryClaim).toHaveSuccessfulTx({ from: f.factory.address, to: f.alice.address });
    expect(testing.getAccountBalance(f.factory.address)).toEqual(P_RESERVE);
    val lease = protocolStart(f, f.alice.address, 991002);
    storageRecoveryTopUp(f.bob.address, lease.address, grams("0.3"));
    val activeReport = lease.sendReconcileLease(
        f.bob.address,
        3,
        { value: lease.minimumValue(0x524c0007) },
    );
    expect(activeReport).toHaveSuccessfulTx<ReportAccepted>({ to: lease.address });
    expect(
        activeReport.findTransaction({ from: lease.address, to: f.alice.address }),
    ).toEqual(null);
    expect(lease.leaseState().phase).toEqual(LeasePhase.Active);
    expect(f.vault.sendClaimVaultSurplus(f.bob.address, 3)).toHaveFailedTx({
        to: f.vault.address,
        exitCode: ProtocolErrors.Unauthorized,
    });
    expect(f.vault.sendClaimVaultSurplus(f.owner, 4)).toHaveFailedTx({
        to: f.vault.address,
        exitCode: ProtocolErrors.InvalidState,
    });
    expect(lease.sendClaimLeaseSurplus(f.bob.address, 5)).toHaveFailedTx({
        to: lease.address,
        exitCode: ProtocolErrors.InvalidState,
    });
    expect(protocolNftOwner()).toEqual(lease.address);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    finishWithFailedClose(f, lease);
    storageRecoveryTopUp(f.bob.address, lease.address, grams("0.3"));
    val leaseClaim = lease.sendClaimLeaseSurplus(f.bob.address, 6);
    expect(leaseClaim).toHaveSuccessfulTx({ from: lease.address, to: f.alice.address });
    expect(leaseClaim.findTransaction({ from: lease.address, to: f.bob.address })).toEqual(null);
    expectProtocolLeaseDeleted(lease);
    storageRecoveryTopUp(f.bob.address, f.vault.address, grams("0.3"));
    val ownerClaim = f.vault.sendClaimVaultSurplus(f.owner, 7);
    expect(ownerClaim).toHaveSuccessfulTx({ from: f.vault.address, to: f.owner });
    expect(testing.getAccountBalance(f.vault.address)).toEqual(PROTOCOL_OWNER_PRICE + P_RESERVE);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    storageRecoveryPayAndWithdraw(f);
}

get fun `test surplus public finish and WithdrawProfit refund unused value to their actual caller`() {
    val f = protocolSetup(false);
    val lease = protocolStart(f, f.alice.address, 991003);
    val settlement = f.vault.sendWithdrawProfit(f.bob.address, 1, { value: grams("1") });
    expect(settlement).toHaveSuccessfulTx({ from: f
            .vault
            .address, to: f.owner, value: PROTOCOL_OWNER_PRICE });
    val refund = settlement.findTransaction({ from: f.vault.address, to: f.bob.address })!;
    val value = refund.loadInMsg<PaymentComment>().info;
    assert (value is TlbInternalMessage) throw 999;
    expect(value.value.grams > grams("0.98")).toBeTrue();
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    testing.setNow(lease.leaseState().expiresAt);
    val finish = lease.sendFinishLease(f.bob.address, 2, { value: grams("2") });
    val returned = finish.findTransaction({ from: lease.address, to: f.bob.address })!;
    val payment = returned.loadInMsg<PaymentComment>().info;
    assert (payment is TlbInternalMessage) throw 999;
    expect(payment.value.grams > grams("1.8")).toBeTrue();
    expect(finish).toHaveSuccessfulTx({ from: lease.address, to: f.alice.address });
    expectProtocolLeaseDeleted(lease);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    f
        .vault
        .sendWithdrawNft(
            f.owner,
            3,
            f.vault.listingPolicy().revision,
            { value: TEST_PAY },
        );
    expect(protocolNftOwner()).toEqual(f.owner);
}

get fun `test surplus dust refund cannot fail an otherwise valid operation with expensive forwarding`() {
    val f = protocolSetup(false);
    val lease = protocolStart(f, f.alice.address, 991004);
    val original = testing.getConfig();
    var expensive = original;
    var forwarding = expensive.getMsgForwardPrices(BASECHAIN);
    forwarding.lumpPrice = grams("0.15") as uint64;
    expensive.setMsgForwardPrices(forwarding, BASECHAIN);
    expect(testing.setConfig(expensive)).toBeTrue();
    val revision = f.vault.listingPolicy().revision;
    val update = f.vault.sendSetAutoRelist(f.owner, 1, revision, false, { value: grams("0.04") });
    expect(update).toHaveSuccessfulTx({ to: f.vault.address });
    expect(f.vault.listingPolicy().revision).toEqual(revision + 1);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(testing.setConfig(original)).toBeTrue();
    expect(protocolNftOwner()).toEqual(lease.address);
    protocolFinish(f, lease);
    storageRecoveryPayAndWithdraw(f);
}

get fun `test surplus lost NFT return notification leaves claims gated until funded reconciliation`() {
    val f = protocolSetup(false);
    val lease = protocolStart(f, f.alice.address, 991005);
    testing.setNow(lease.leaseState().expiresAt);
    val cursor = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: lease.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: FinishLease { queryId: 1 },
        }),
    );
    val roots = cursor.executeN(1);
    val report = roots.at(0).outMessages.get(1);
    val callerRefund = roots.at(0).outMessages.get(2);
    val nftSteps = cursor.executeTill<NftTransfer>({ to: PROTOCOL_NFT });
    val excess = nftSteps.at(nftSteps.size() - 1).outMessages.get(1);
    cursor.close();
    net.send(lease.address, OutMessage { messageCell: callerRefund });
    expect(lease.sendClaimLeaseSurplus(f.bob.address, 2)).toHaveFailedTx({
        to: lease.address,
        exitCode: ProtocolErrors.InvalidState,
    });
    expect(f.vault.sendClaimVaultSurplus(f.owner, 3)).toHaveFailedTx({
        to: f.vault.address,
        exitCode: ProtocolErrors.InvalidState,
    });
    net.send(lease.address, OutMessage { messageCell: report });
    expect(f.vault.cycleReceipt(1)!.returned).toBeFalse();
    net.send(PROTOCOL_NFT, OutMessage { messageCell: excess });
    f.vault.sendRecoverVault(f.bob.address, 8, { value: f.vault.minimumValue(0x52560007, 0) });
    expect(protocolNftOwner(f.nft)).toEqual(f.vault.address);
    expectProtocolLeaseDeleted(lease);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    storageRecoveryPayAndWithdraw(f);
}

get fun `test surplus old closed rental cannot drain a newer renter gas or redirect its NFT`() {
    val f = protocolSetup();
    val old = protocolStart(f, f.alice.address, 991006);
    protocolFinish(f, old);
    val current = protocolStart(f, f.bob.address, 991007);
    val before = testing.getAccountBalance(f.vault.address);
    val money = f.vault.vaultMoney().toCell().hash();
    val id = protocolLeaseReceipt(f, old).identity.load();
    val state = protocolLeaseReceipt(f, old);
    val report = LeaseReport {
        sequence: id.sequence,
        identityHash: id.toCell().hash(),
        decision: state.decision,
        startedAt: state.startedAt,
        expiresAt: state.expiresAt,
        terminal: true,
    };
    val duplicate = f.vault.sendAny(old.address, report.toCell(), { value: messageValue() });
    expect(duplicate).toHaveSuccessfulTx<LeaseReport>({ to: f.vault.address });
    expect(
        duplicate.findTransaction({ from: old.address, to: f.vault.address }) != null,
    ).toBeTrue();
    expect(testing.getAccountBalance(f.vault.address) >= before).toBeTrue();
    expectVaultSolvent(f);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    expect(protocolNftOwner()).toEqual(current.address);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Active);
    f.vault.sendRecoverLease(f.bob.address, 1, 1, { value: f.vault.minimumValue(0x5256000a, 0) });
    expectProtocolLeaseDeleted(old);
    expect(protocolNftOwner()).toEqual(current.address);
    protocolFinish(f, current);
    expect(f.vault.vaultMoney().ownerDue).toEqual(2 * PROTOCOL_OWNER_PRICE);
}

get fun `test surplus depleted old operating baseline does not require recreating already consumed funds`() {
    val f = protocolSetup(false);
    storageRecoveryTopUp(f.owner, f.vault.address, grams("1"));
    val lease = protocolStart(f, f.alice.address, 991008);
    expect(f.vault.vaultRuntime().current!.load().gasBaseline > grams("1")).toBeTrue();
    setRefundTestBalance(f.vault.address, PROTOCOL_PRICE + P_RESERVE);
    protocolFinish(f, lease);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    storageRecoveryPayAndWithdraw(f);
}

get fun `test surplus vault owner cannot withdraw renter refund liabilities`() {
    val f = protocolSetup(false);
    adversarialAbort(f, f.alice.address, 991009);
    f.vault.sendPublishListing(f.owner, 1, f.vault.listingPolicy().revision);
    storageRecoveryTopUp(f.owner, f.vault.address, grams("0.7"));
    val lease = protocolStart(f, f.bob.address, 991010);
    val cycle = protocolLeaseReceipt(f, lease);
    val finish = protocolFinish(f, lease);
    expect(confirmationCount(finish, f, lease)).toEqual(1);
    expect(
        finish.findTransaction({ from: lease.address, to: f.vault.address, bounced: true }),
    ).toEqual(null);
    expect(testing.getAccountBalance(f.vault.address)).toEqual(
        PROTOCOL_PRICE + PROTOCOL_OWNER_PRICE + cycle.gasBaseline,
    );
    val before = f.vault.vaultMoney().toCell().hash();
    f.vault.sendClaimVaultSurplus(f.owner, 1);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(before);
    expect(testing.getAccountBalance(f.vault.address)).toEqual(
        PROTOCOL_PRICE + PROTOCOL_OWNER_PRICE + P_RESERVE,
    );
    val refund = f.vault.sendClaimRefund(f.bob.address, 2, f.alice.address, { value: TEST_PAY });
    expect(refund).toHaveSuccessfulTx({ from: f.vault.address, to: f
            .alice
            .address, value: PROTOCOL_PRICE });
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
    storageRecoveryPayAndWithdraw(f);
}

fun optimizedExactBudgetLifecycle(multiplier: uint32) {
    val f = protocolSetup(false, false, false);
    val original = testing.getConfig();
    var scenarioConfig = original;
    var gas = scenarioConfig.getGasPrices(BASECHAIN);
    gas.other.gasPrice *= multiplier;
    scenarioConfig.setGasPrices(gas, BASECHAIN);
    expect(testing.setConfig(scenarioConfig)).toBeTrue();
    setRefundTestBalance(f.factory.address, P_RESERVE);
    expect(
        f
            .factory
            .sendAny(f.owner, f.create.toCell(), { value: f.factory.minimumValue(0x52460001) }),
    ).toHaveSuccessfulTx<VaultReady>({ to: f.factory.address });
    val deposit = net.send(
        f.owner,
        createMessage({
            dest: f.nft,
            value: nftValue(),
            bounce: BounceMode.Only256BitsOfBody,
            body: protocolNftBody(
                1,
                f.vault.address,
                f.owner,
                nftForwardValue(),
                emptyProtocolPayload(),
            ),
        }),
    );
    expect(deposit).toHaveAllSuccessfulTxs();
    expect(testing.getAccountBalance(f.vault.address)).toEqual(P_RESERVE);
    val rent = protocolRent(f, 992001);
    val started = f
        .vault
        .sendAny(
            f.alice.address,
            rent.toCell(),
            { value: f.vault.minimumValue(0x52560005, 0) },
        );
    expect(started).toHaveSuccessfulTx<LeaseReport>({ to: f.vault.address });
    val lease = RentalLease.fromAddress(f.vault.vaultRuntime().current!.load().lease);
    expect(protocolNftOwner()).toEqual(lease.address);
    expect(lease.leaseState().phase).toEqual(LeasePhase.Active);
    val settled = f
        .vault
        .sendWithdrawProfit(f.bob.address, 2, { value: f.vault.minimumValue(0x5256000e, 0) });
    expect(settled).toHaveTx({ from: f.vault.address, to: f.owner, value: PROTOCOL_OWNER_PRICE });
    testing.setNow(lease.leaseState().expiresAt);
    setRefundTestBalance(lease.address, P_RESERVE);
    val finish = lease.sendFinishLease(f.bob.address, 3, { value: lease.minimumValue(0x524c0005) });
    expect(finish).toHaveSuccessfulTx<ReturnConfirmed>({ to: lease.address });
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expectProtocolLeaseDeleted(lease);
    val withdrawn = f
        .vault
        .sendWithdrawNft(
            f.owner,
            4,
            f.vault.listingPolicy().revision,
            { value: f.vault.minimumValue(0x52560004, 0) },
        );
    expect(withdrawn).toHaveAllSuccessfulTxs();
    expect(protocolNftOwner()).toEqual(f.owner);
    expect(
        f.vault.vaultMoney().lockedRent + f.vault.vaultMoney().ownerDue +
            f.vault.vaultMoney().totalRefunds,
    ).toEqual(0);
    expect(testing.setConfig(original)).toBeTrue();
}

get fun `test optimized exact budgets complete the rental with reserve-only operating balances`() {
    optimizedExactBudgetLifecycle(1);
}

get fun `test optimized exact budgets remain sufficient with doubled gas prices`() {
    optimizedExactBudgetLifecycle(2);
}

get fun `test optimized exact budgets remain sufficient with fivefold gas prices`() {
    optimizedExactBudgetLifecycle(5);
}

get fun `test optimized public budgets reject one nano below each operation threshold`() {
    val f = protocolSetup(false);
    expectRejectedRentUnchanged(
        f,
        protocolRent(f, 992002).toCell(),
        false,
        f.vault.minimumValue(0x52560005, 0) - 1,
    );
    val lease = protocolStart(f, f.alice.address, 992002);
    expect(
        lease.sendFinishLease(f.bob.address, 1, { value: finishBudget() - 1 }),
    ).toHaveFailedTx({ to: lease.address, exitCode: ProtocolErrors.InsufficientBudget });
    expect(
        lease.sendReconcileLease(f.bob.address, 2, { value: lease.minimumValue(0x524c0007) - 1 }),
    ).toHaveFailedTx({ to: lease.address, exitCode: ProtocolErrors.InsufficientBudget });
    expect(
        f
            .vault
            .sendRetryCycle(f.bob.address, 3, { value: f.vault.minimumValue(0x52560006, 0) - 1 }),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InsufficientBudget });
    expect(
        f.vault.sendWithdrawProfit(f.bob.address, 4, { value: accountingBudget() - 1 }),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InsufficientBudget });
    expect(
        f
            .vault
            .sendClaimRefund(f.bob.address, 4, f.alice.address, { value: accountingBudget() - 1 }),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InsufficientBudget });
    expect(protocolNftOwner()).toEqual(lease.address);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    protocolFinish(f, lease);
    expect(
        f
            .vault
            .sendWithdrawNft(
                f.owner,
                5,
                f.vault.listingPolicy().revision,
                { value: withdrawBudget() - 1 },
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InsufficientBudget });
    expect(protocolNftOwner()).toEqual(f.vault.address);
    storageRecoveryPayAndWithdraw(f);
}

get fun `test current fee quote creates a vault for one tenth GRAM and exposes exact public thresholds`() {
    val f = protocolSetup(false, false, false);
    expect(f.factory.minimumValue(0x52460001)).toEqual(grams("0.1"));
    expect(f.factory.minimumValue(0x52460002)).toEqual(grams("0.1"));
    expect(f.factory.minimumValue(0x52460005) <= grams("0.26")).toBeTrue();
    expect(f.factory.minimumValue(0x52460005)).toEqual(recoveryBudget(f.factory.factoryInfo()));
    expect(f.factory.minimumValue(0x52460006)).toEqual(accountingBudget());
    f.factory.sendAny(f.owner, f.create.toCell(), { value: grams("0.1") });
    expect(f.factory.vaultRecord(vaultId(f.vault.vaultIdentity()))!.ready).toBeTrue();
    expect(f.vault.minimumValue(0x52560001, 0)).toEqual(0);
    expect(f.vault.minimumValue(0x52560002, 0)).toEqual(0);
    expect(f.vault.minimumValue(0x52560003, 0)).toEqual(0);
    expect(f.vault.minimumValue(0x5256000d, 0)).toEqual(0);
    expect(f.vault.minimumValue(0x52560004, 0)).toEqual(withdrawBudget());
    expect(f.vault.minimumValue(0x52560005, 0)).toEqual(
        PROTOCOL_PRICE + rentBudget(build("RentalLease")),
    );
    expect(f.vault.minimumValue(0x52560007, 0)).toEqual(vaultProbeBudget());
    expect(f.vault.minimumValue(0x5256000e, 0)).toEqual(accountingBudget());
    expect(f.vault.minimumValue(0x5256000f, 0)).toEqual(accountingBudget());
    expect(f.vault.minimumValue(0x5256000a, 0)).toEqual(restoreBudget(build("RentalLease")));
    expect(f.vault.minimumValue(0x5256000b, 0)).toEqual(accountingBudget());
    expect(f.vault.minimumValue(0x5256000c, 0)).toEqual(accountingBudget());
    expect(f.vault.minimumValue(0x52560005, 0) <= PROTOCOL_PRICE + grams("0.15")).toBeTrue();
    expect(f.vault.minimumValue(0x52560004, 0) <= grams("0.02")).toBeTrue();
    expect(f.vault.minimumValue(0x5256000e, 0) <= grams("0.01")).toBeTrue();
    expect(f.vault.minimumValue(0x5256000a, 0) <= grams("0.17")).toBeTrue();
    protocolMoveNft(f.owner, f.vault.address, emptyProtocolPayload(), nftForwardValue());
    val lease = protocolStart(f, f.alice.address, 993001);
    expect(f.vault.minimumValue(0x52560006, 0)).toEqual(statusBudget());
    expect(lease.minimumValue(0x524c0005)).toEqual(finishBudget());
    expect(lease.minimumValue(0x524c0007)).toEqual(statusBudget());
    expect(lease.minimumValue(0x524c000b)).toEqual(emergencyBudget());
    expect(lease.minimumValue(0x524c000c)).toEqual(accountingBudget());
    expect(lease.minimumValue(0x524c0005) <= grams("0.08")).toBeTrue();
    expect(lease.minimumValue(0x524c0007) <= grams("0.02")).toBeTrue();
    expect(lease.minimumValue(0x524c000b) <= grams("0.13")).toBeTrue();
    protocolFinish(f, lease);
    expectProtocolLeaseDeleted(lease);
    storageRecoveryPayAndWithdraw(f);
}

get fun `test live fee quotes rise before acceptance and keep both custody and credits recoverable`() {
    val f = protocolSetup(false);
    val lease = protocolStart(f, f.alice.address, 993002);
    val original = testing.getConfig();
    val oldFinish = lease.minimumValue(0x524c0005);
    val oldRestore = f.vault.minimumValue(0x5256000a, 0);
    var expensive = original;
    var gas = expensive.getGasPrices(BASECHAIN);
    gas.other.gasPrice *= 5;
    expensive.setGasPrices(gas, BASECHAIN);
    expect(testing.setConfig(expensive)).toBeTrue();
    expect(lease.minimumValue(0x524c0005) > oldFinish).toBeTrue();
    expect(f.vault.minimumValue(0x5256000a, 0) > oldRestore).toBeTrue();
    testing.setNow(lease.leaseState().expiresAt);
    val finished = lease.sendFinishLease(
        f.bob.address,
        1,
        { value: lease.minimumValue(0x524c0005) },
    );
    expect(finished).toHaveSuccessfulTx<ReturnConfirmed>({ to: lease.address });
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(testing.setConfig(original)).toBeTrue();
    storageRecoveryPayAndWithdraw(f);
}

get fun `test delayed return notification cannot refund a later owner topup to the old renter`() {
    val f = protocolSetup(false);
    val lease = protocolStart(f, f.alice.address, 993003);
    testing.setNow(lease.leaseState().expiresAt);
    val cursor = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: lease.address,
            value: TEST_PAY,
            bounce: BounceMode.NoBounce,
            body: FinishLease { queryId: 1 },
        }),
    );
    val roots = cursor.executeN(1);
    val report = roots.at(0).outMessages.get(1);
    val refund = roots.at(0).outMessages.get(2);
    val nftSteps = cursor.executeTill<NftTransfer>({ to: PROTOCOL_NFT });
    val nftTx = nftSteps.at(nftSteps.size() - 1);
    val notification = nftTx.outMessages.get(0);
    val excess = nftTx.outMessages.get(1);
    cursor.close();
    net.send(lease.address, OutMessage { messageCell: refund });
    net.send(lease.address, OutMessage { messageCell: report });
    net.send(PROTOCOL_NFT, OutMessage { messageCell: excess });
    f.vault.sendRecoverVault(f.bob.address, 8, { value: f.vault.minimumValue(0x52560007, 0) });
    expectProtocolLeaseDeleted(lease);
    expect(f.vault.vaultRuntime().current).toEqual(null);
    expect(
        f.vault.sendWithdrawProfit(f.owner, 2, { value: f.vault.minimumValue(0x5256000e, 0) }),
    ).toHaveSuccessfulTx({ from: f.vault.address, to: f.owner, value: PROTOCOL_OWNER_PRICE });
    storageRecoveryTopUp(f.owner, f.vault.address, grams("1"));
    f.vault.sendPublishListing(f.owner, 3, f.vault.listingPolicy().revision);
    val current = protocolStart(f, f.bob.address, 993005);
    val before = testing.getAccountBalance(f.vault.address);
    val delayed = net.send(PROTOCOL_NFT, OutMessage { messageCell: notification });
    expect(delayed.findTransaction({ from: f.vault.address, to: f.alice.address })).toEqual(null);
    expect(testing.getAccountBalance(f.vault.address) > before - grams("0.02")).toBeTrue();
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Active);
    expect(f.vault.vaultRuntime().current!.load().lease).toEqual(current.address);
    expect(current.leaseState().phase).toEqual(LeasePhase.Active);
    expect(protocolNftOwner()).toEqual(current.address);
    protocolFinish(f, current);
    storageRecoveryPayAndWithdraw(f);
}

get fun `test surplus claim retries a failed full refund without retaining a reserve`() {
    val f = protocolSetup(false);
    val lease = protocolStart(f, f.alice.address, 993004);
    finishWithFailedClose(f, lease);
    val prior = testing.getAccountBalance(lease.address);
    val budget = lease.minimumValue(0x524c000c);
    val trace = lease.sendClaimLeaseSurplus(f.bob.address, 1, { value: budget });
    expect(trace).toHaveSuccessfulTx({ from: lease.address, to: f.alice.address });
    val returned = trace.findTransaction({ from: lease.address, to: f.alice.address })!;
    val payment = returned.loadInMsg<PaymentComment>().info;
    assert (payment is TlbInternalMessage) throw 999;
    expect(payment.value.grams > prior).toBeTrue();
    expect(trace.findTransaction({ from: lease.address, to: f.bob.address })).toEqual(null);
    expectProtocolLeaseDeleted(lease);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    storageRecoveryPayAndWithdraw(f);
}

fun reviewReserveOnlyRestoration(multiplier: uint32) {
    val f = protocolSetup(false);
    val originalConfig = testing.getConfig();
    var scenario = originalConfig;
    var gas = scenario.getGasPrices(BASECHAIN);
    gas.other.gasPrice *= multiplier;
    scenario.setGasPrices(gas, BASECHAIN);
    expect(testing.setConfig(scenario)).toBeTrue();
    val lease = protocolStart(f, f.alice.address, 994001);
    val checkpoint = lease.leaseState();
    storageRecoveryDeleteAccount(f.bob.address, lease.address, 1, 100000000000);
    setRefundTestBalance(f.vault.address, PROTOCOL_PRICE + P_RESERVE);
    val money = f.vault.vaultMoney().toCell().hash();
    val restored = f
        .vault
        .sendRecoverLease(f.bob.address, 1, 1, { value: f.vault.minimumValue(0x5256000a, 0) });
    expect(restored).toHaveSuccessfulTx<RestoreLease>({ to: lease.address });
    expect(restored).toHaveSuccessfulTx<ReportAccepted>({ to: lease.address });
    expect(lease.leaseState().reportAcknowledged).toBeTrue();
    expect(lease.leaseState().phase).toEqual(LeasePhase.Active);
    expect(lease.leaseState().expiresAt).toEqual(checkpoint.expiresAt);
    expect(lease.leaseState().startedAt).toEqual(checkpoint.startedAt);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    expect(protocolNftOwner()).toEqual(lease.address);
    expect(testing.getAccountBalance(f.vault.address) >= PROTOCOL_PRICE + P_RESERVE).toBeTrue();
    protocolFinish(f, lease);
    storageRecoveryPayAndWithdraw(f);
    expect(testing.setConfig(originalConfig)).toBeTrue();
}

get fun `test review reserve-only restoration funds its acknowledgement at the exact quote`() {
    reviewReserveOnlyRestoration(1);
}

get fun `test review reserve-only restoration funds its acknowledgement with fivefold gas`() {
    reviewReserveOnlyRestoration(5);
}

fun reviewReserveOnlyReturnRetry(multiplier: uint32, emergency: bool = false) {
    val f = protocolSetup(false);
    val original = testing.getConfig();
    var scenario = original;
    var gas = scenario.getGasPrices(BASECHAIN);
    gas.other.gasPrice *= multiplier;
    scenario.setGasPrices(gas, BASECHAIN);
    expect(testing.setConfig(scenario)).toBeTrue();
    val lease = protocolStart(f, f.alice.address, 995001);
    testing.setNow(lease.leaseIdentity().emergencyReturnAt());
    val cursor = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: lease.address,
            value: lease.minimumValue(0x524c0005),
            bounce: BounceMode.NoBounce,
            body: FinishLease { queryId: 1 },
        }),
    );
    val roots = cursor.executeN(1);
    val report = roots.at(0).outMessages.get(1);
    cursor.executeTill<NftTransfer>({ to: f.nft });
    cursor.close();
    net.send(lease.address, OutMessage { messageCell: report });
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(lease.leaseState().phase).toEqual(LeasePhase.Returning);
    expect(f.vault.cycleReceipt(1)!.returned).toBeFalse();
    setRefundTestBalance(lease.address, P_RESERVE);
    setRefundTestBalance(f.vault.address, PROTOCOL_PRICE + P_RESERVE);
    val retry = emergency
        ? lease.sendEmergencyReturnNft(f.bob.address, 2, { value: lease.minimumValue(0x524c000b) })
        : lease.sendReconcileLease(f.bob.address, 2, { value: lease.minimumValue(0x524c0007) });
    expect(retry).toHaveSuccessfulTx<ReturnConfirmed>({ to: lease.address });
    expectProtocolLeaseDeleted(lease);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(f.vault.vaultRuntime().current).toEqual(null);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expectProtocolLeaseDeleted(lease);
    storageRecoveryPayAndWithdraw(f);
    expect(testing.setConfig(original)).toBeTrue();
}

get fun `test review reserve-only return retry funds its final confirmation at the exact quote`() {
    reviewReserveOnlyReturnRetry(1);
}

get fun `test review reserve-only return retry funds its final confirmation with fivefold gas`() {
    reviewReserveOnlyReturnRetry(5);
}

get fun `test review reserve-only emergency return funds its final confirmation with fivefold gas`() {
    reviewReserveOnlyReturnRetry(5, true);
}

fun reviewHistoryFreeSurplus(multiplier: uint32, loseExcess: bool = false) {
    val f = protocolSetup(false);
    val lease = protocolStart(f, f.alice.address, 996001);
    val identity = lease.leaseIdentity();
    val key = vaultId(f.vault.vaultIdentity());
    f.vault.sendWithdrawProfit(f.bob.address, 1, { value: TEST_PAY });
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    storageRecoveryDeleteAccount(f.bob.address, f.vault.address, 1, 100000000000);
    storageRecoveryDeleteAccount(f.bob.address, lease.address, 1, 100000000000);
    val original = testing.getConfig();
    var scenario = original;
    var gas = scenario.getGasPrices(BASECHAIN);
    gas.other.gasPrice *= multiplier;
    scenario.setGasPrices(gas, BASECHAIN);
    expect(testing.setConfig(scenario)).toBeTrue();
    val boot = LeaseInit { identity: identity.toCell() };
    val recreated = RentalLease.fromStorage(boot);
    expect(recreated.address).toEqual(lease.address);
    recreated.deploy(f.bob.address, { value: leaseReserve() + grams("0.3") });
    expect(
        recreated.deploy(f.bob.address, { value: leaseReserve() + grams("0.3") }),
    ).toHaveSuccessfulTx({ to: lease.address });
    testing.setNow(identity.emergencyReturnAt() - 1);
    expect(lease.sendClaimLeaseSurplus(f.bob.address, 2)).toHaveFailedTx({
        to: lease.address,
        exitCode: ProtocolErrors.InvalidState,
    });
    expect(
        lease.sendEmergencyReturnNft(f.bob.address, 3, { value: lease.minimumValue(0x524c000b) }),
    ).toHaveFailedTx({ to: lease.address, exitCode: ProtocolErrors.NotExpired });
    expect(protocolNftOwner()).toEqual(lease.address);
    testing.setNow(identity.emergencyReturnAt());
    expectPermissionDenied(f.bob.address, lease.address, NftExcesses { queryId: 0 }.toCell());
    if (loseExcess) {
        val cursor = testing.createTraceIterationCursor(
            f.bob.address,
            createMessage({
                dest: lease.address,
                value: lease.minimumValue(0x524c000b),
                bounce: BounceMode.NoBounce,
                body: EmergencyReturnNft { queryId: 4 },
            }),
        );
        val root = cursor.executeN(1);
        cursor.executeTill<NftTransfer>({ to: f.nft });
        cursor.close();
        net.send(lease.address, OutMessage { messageCell: root.at(0).outMessages.get(1) });
        expect(testing.getAccountBalance(lease.address) > leaseReserve()).toBeTrue();
        val claimed = lease.sendClaimLeaseSurplus(f.bob.address, 5);
        expect(claimed).toHaveSuccessfulTx({ from: lease.address, to: f.alice.address });
        expect(claimed.findTransaction({ from: lease.address, to: f.bob.address })).toEqual(null);
    } else {
        val recovered = lease.sendEmergencyReturnNft(
            f.bob.address,
            4,
            { value: lease.minimumValue(0x524c000b) },
        );
        expect(recovered).toHaveSuccessfulTx<NftExcesses>({ to: lease.address });
        expect(recovered).toHaveSuccessfulTx({ from: lease.address, to: f.alice.address });
    }
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(testing.getAccountBalance(lease.address)).toEqual(leaseReserve());
    val claimBudget = lease.minimumValue(0x524c000c);
    val callerBefore = testing.getAccountBalance(f.bob.address);
    val renterBefore = testing.getAccountBalance(f.alice.address);
    val noSurplus = lease.sendClaimLeaseSurplus(f.bob.address, 50, { value: claimBudget });
    expectCommentTransfers(
        noSurplus,
        lease.address,
        f.bob.address,
        "Rent payment rejected".literalSlice(),
    );
    val refund = noSurplus.findTransaction({ from: lease.address, to: f.bob.address })!;
    val payment = refund.loadInMsg<RemainingBitsAndRefs>().info;
    assert (payment is TlbInternalMessage) throw 999;
    expect(payment.value.grams).toEqual(claimBudget - actorFees(noSurplus, lease.address));
    expect(testing.getAccountBalance(f.bob.address)).toEqual(
        callerBefore + payment.value.grams - actorFees(noSurplus, f.bob.address),
    );
    expect(testing.getAccountBalance(f.alice.address)).toEqual(renterBefore);
    expect(noSurplus.findTransaction({ from: lease.address, to: f.alice.address })).toEqual(null);
    expect(testing.getAccountBalance(lease.address)).toEqual(leaseReserve());
    expect(lease.leaseState().decision).toEqual(LeaseDecision.Unknown);
    expect(lease.leaseState().pendingQuery).toEqual(0);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    if (multiplier == 1) {
        expect(lease.minimumValue(0x524c000b)).toEqual(grams("0.1"));
    } else {
        expect(lease.minimumValue(0x524c000b) > grams("0.1")).toBeTrue();
    }
    storageRecoveryTopUp(f.bob.address, lease.address, grams("0.3"));
    val bounced = lease.sendEmergencyReturnNft(
        f.bob.address,
        6,
        { value: lease.minimumValue(0x524c000b) },
    );
    expect(bounced).toHaveFailedTx<NftTransfer>({ to: f.nft, exitCode: 216 });
    expect(bounced).toHaveSuccessfulTx({ from: lease.address, to: f.alice.address });
    expect(bounced).toHaveSuccessfulTx({ from: lease.address, to: f.bob.address });
    expect(testing.getAccountBalance(lease.address)).toEqual(leaseReserve());
    expect(lease.leaseState().decision).toEqual(LeaseDecision.Unknown);
    expect(lease.leaseState().phase).toEqual(LeasePhase.AwaitingNft);
    expect(lease.leaseState().pendingQuery).toEqual(0);
    expect(lease.leaseState().initialized).toBeFalse();
    f
        .factory
        .sendRecoverRentalNft(
            f.bob.address,
            7,
            key,
            identity,
            { value: f.factory.minimumValue(0x52460005) },
        );
    expect(f.vault.cycleReceipt(1)).toEqual(null);
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(testing.setConfig(original)).toBeTrue();
    vaultRecoveryFinish(f);
}

get fun `test review history-free recovery refunds NFT excess and bounced retry without a journal`() {
    reviewHistoryFreeSurplus(1);
}

get fun `test review history-free recovery refunds excess with fivefold gas`() {
    reviewHistoryFreeSurplus(5);
}

get fun `test review history-free recovery surplus stays claimable after a lost NFT excess`() {
    reviewHistoryFreeSurplus(1, true);
}

fun reviewClosedRecoverySurplus(multiplier: uint32, lateNft: bool) {
    val f = protocolSetup(false);
    val lease = protocolStart(f, f.alice.address, 996002);
    finishWithFailedClose(f, lease);
    f.vault.sendWithdrawProfit(f.bob.address, 1, { value: TEST_PAY });
    if (lateNft) {
        protocolMoveNft(f.vault.address, lease.address, emptyProtocolPayload(), 0);
    }
    storageRecoveryDeleteAccount(f.bob.address, f.vault.address, 1, 100000000000);
    val original = testing.getConfig();
    var scenario = original;
    var gas = scenario.getGasPrices(BASECHAIN);
    gas.other.gasPrice *= multiplier;
    scenario.setGasPrices(gas, BASECHAIN);
    expect(testing.setConfig(scenario)).toBeTrue();
    setRefundTestBalance(lease.address, P_RESERVE);
    val budget = lease.minimumValue(0x524c0007);
    if (multiplier == 1) {
        expect(budget).toEqual(grams("0.1"));
    }
    val recovered = lease.sendReconcileLease(f.bob.address, 2, { value: budget });
    expect(recovered).toHaveSuccessfulTx({ to: lease.address });
    expect(recovered).toHaveSuccessfulTx({ from: lease.address, to: f.bob.address });
    expectProtocolLeaseDeleted(lease);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(testing.setConfig(original)).toBeTrue();
}

get fun `test review closed recovery refunds a failed custody probe without a parent journal`() {
    reviewClosedRecoverySurplus(1, false);
}

get fun `test review closed recovery refunds a failed custody probe with fivefold gas`() {
    reviewClosedRecoverySurplus(5, false);
}

get fun `test review closed recovery returns a late NFT for one tenth GRAM without a journal`() {
    reviewClosedRecoverySurplus(1, true);
}

get fun `test review closed recovery returns a late NFT with fivefold gas without a journal`() {
    reviewClosedRecoverySurplus(5, true);
}

get fun `test review public creation retry refunds its caller without consuming prior factory funds`() {
    val f = protocolSetup(false);
    val prior = testing.getAccountBalance(f.factory.address);
    val budget = f.factory.minimumValue(0x52460002);
    val retry = f
        .factory
        .sendRetryCreateVault(
            f.bob.address,
            1,
            vaultId(f.vault.vaultIdentity()),
            { value: budget },
        );
    expect(retry).toHaveAllSuccessfulTxs();
    expect(testing.getAccountBalance(f.factory.address)).toEqual(prior);
    val refund = retry.findTransaction({ from: f.factory.address, to: f.bob.address })!;
    val incoming = refund.loadInMsg<PaymentComment>().info;
    assert (incoming is TlbInternalMessage) throw 999;
    expect(incoming.value.grams > 0 && incoming.value.grams < budget).toBeTrue();
    expect(protocolNftOwner()).toEqual(f.vault.address);
}

get fun `test SetListing updates terms and disables auto relisting without closing the listing`() {
    val f = protocolSetup();
    val stale = protocolRent(f, 1001001);
    val price = 2 * PROTOCOL_PRICE;
    val duration = PROTOCOL_DURATION * 2;
    expect(
        f
            .vault
            .sendSetListing(
                f.owner,
                1,
                0,
                price / (duration / P_SECONDS_PER_DAY),
                duration / P_SECONDS_PER_DAY,
                duration / P_SECONDS_PER_DAY,
                DiscountSchedule {},
                false,
                null,
                { value: accountingBudget() },
            ),
    ).toHaveSuccessfulTx<SetListing>({ to: f.vault.address });
    val policy = f.vault.listingPolicy();
    expect(policy.revision).toEqual(1);
    expect(policy.pricePerDay).toEqual(price / (duration / P_SECONDS_PER_DAY));
    expect(policy.minDays * P_SECONDS_PER_DAY).toEqual(duration);
    expect(policy.maxDays).toEqual(policy.minDays);
    expect(policy.autoRelist).toBeFalse();
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Ready);
    expectRejectedRentUnchanged(f, stale.toCell());
    val lease = protocolStart(f, f.alice.address, 1001002);
    expect(lease.leaseIdentity().quote.load().price).toEqual(price);
    expect(lease.leaseState().expiresAt - lease.leaseState().startedAt).toEqual(duration);
    protocolFinish(f, lease);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    expect(
        f.vault.sendWithdrawProfit(f.bob.address, 2, { value: accountingBudget() }),
    ).toHaveSuccessfulTx({ from: f.vault.address, to: f.owner, value: ownerProceeds(price) });
    f.vault.sendWithdrawNft(f.owner, 3, policy.revision, { value: withdrawBudget() });
    expect(protocolNftOwner()).toEqual(f.owner);
}

get fun `test SetListing explicit pause survives public custody probes and creation retries`() {
    val f = protocolSetup();
    f
        .vault
        .sendSetListing(
            f.owner,
            1,
            0,
            PROTOCOL_PRICE,
            1,
            1,
            DiscountSchedule {},
            true,
            false,
        );
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    expect(f.vault.listingPolicy().autoRelist).toBeTrue();
    val cursor = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: f.vault.address,
            value: f.vault.minimumValue(0x52560007, 0),
            bounce: BounceMode.NoBounce,
            body: RecoverVault { queryId: 2 },
        }),
    );
    val root = cursor.executeN(1).at(0);
    cursor.close();
    expect(f.vault.vaultRuntime().probe != null).toBeTrue();
    expect(
        f
            .vault
            .sendSetListing(
                f.owner,
                3,
                1,
                PROTOCOL_PRICE,
                1,
                1,
                DiscountSchedule {},
                true,
                true,
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InvalidState });
    net.send(f.vault.address, OutMessage { messageCell: root.outMessages.get(0) });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    expect(f.vault.vaultRuntime().probe).toEqual(null);
    f
        .factory
        .sendRetryCreateVault(
            f.bob.address,
            4,
            vaultId(f.vault.vaultIdentity()),
            { value: f.factory.minimumValue(0x52460002) },
        );
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    expect(f.vault.listingPolicy().revision).toEqual(1);
    expect(
        f
            .vault
            .sendSetListing(
                f.owner,
                5,
                1,
                2 * PROTOCOL_PRICE,
                1,
                1,
                DiscountSchedule {},
                false,
                true,
            ),
    ).toHaveSuccessfulTx<SetListing>({ to: f.vault.address });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Ready);
    expect(f.vault.listingPolicy().autoRelist).toBeFalse();
    expect(f.vault.listingPolicy().revision).toEqual(2);
    f.vault.sendWithdrawNft(f.owner, 6, 2, { value: withdrawBudget() });
    expect(protocolNftOwner()).toEqual(f.owner);
}

get fun `test SetListing during a rental changes future terms without changing custody or deadline`() {
    val f = protocolSetup();
    val lease = protocolStart(f, f.alice.address, 1001003);
    val before = lease.leaseState().toCell().hash();
    val money = f.vault.vaultMoney().toCell().hash();
    expect(
        f
            .vault
            .sendSetListing(
                f.owner,
                1,
                0,
                3 * PROTOCOL_PRICE / 2,
                2,
                2,
                DiscountSchedule {},
                false,
                null,
            ),
    ).toHaveSuccessfulTx<SetListing>({ to: f.vault.address });
    expect(f.vault.listingPolicy().revision).toEqual(1);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Active);
    expect(lease.leaseState().toCell().hash()).toEqual(before);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    expect(protocolNftOwner()).toEqual(lease.address);
    var listed = false;
    repeat (2) {
        expect(
            f
                .vault
                .sendSetListing(
                    f.owner,
                    2,
                    1,
                    PROTOCOL_PRICE,
                    1,
                    1,
                    DiscountSchedule {},
                    true,
                    listed,
                ),
        ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InvalidState });
        listed = true;
    }
    expect(f.vault.listingPolicy().revision).toEqual(1);
    expect(lease.leaseState().toCell().hash()).toEqual(before);
    protocolFinish(f, lease);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    storageRecoveryPayAndWithdraw(f);
}

get fun `test SetListing preserves or cancels owner publication intent across replaced custody probes`() {
    val f = protocolSetup();
    f
        .vault
        .sendSetListing(
            f.owner,
            1,
            0,
            PROTOCOL_PRICE,
            1,
            1,
            DiscountSchedule {},
            true,
            false,
        );
    val first = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: f.vault.address,
            value: vaultProbeBudget(),
            bounce: BounceMode.NoBounce,
            body: RecoverVault { queryId: 2 },
        }),
    );
    val oldProbe = first.executeN(1).at(0).outMessages.get(0);
    first.close();
    f.vault.sendSetAutoRelist(f.owner, 3, 1, true);
    expect(f.vault.vaultRuntime().publishAfterProbe).toBeTrue();
    val second = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: f.vault.address,
            value: vaultProbeBudget(),
            bounce: BounceMode.NoBounce,
            body: RecoverVault { queryId: 4 },
        }),
    );
    val newProbe = second.executeN(1).at(0).outMessages.get(0);
    second.close();
    net.send(f.vault.address, OutMessage { messageCell: oldProbe });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    expect(f.vault.vaultRuntime().publishAfterProbe).toBeTrue();
    f
        .vault
        .sendSetListing(
            f.owner,
            5,
            2,
            PROTOCOL_PRICE,
            1,
            1,
            DiscountSchedule {},
            false,
            null,
        );
    net.send(f.vault.address, OutMessage { messageCell: newProbe });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Ready);
    expect(f.vault.vaultRuntime().publishAfterProbe).toBeFalse();
    expect(f.vault.listingPolicy().autoRelist).toBeFalse();
    f
        .vault
        .sendSetListing(
            f.owner,
            6,
            3,
            PROTOCOL_PRICE,
            1,
            1,
            DiscountSchedule {},
            true,
            false,
        );
    val third = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: f.vault.address,
            value: vaultProbeBudget(),
            bounce: BounceMode.NoBounce,
            body: RecoverVault { queryId: 7 },
        }),
    );
    val canceledProbe = third.executeN(1).at(0).outMessages.get(0);
    third.close();
    f.vault.sendSetAutoRelist(f.owner, 8, 4, true);
    expect(f.vault.vaultRuntime().publishAfterProbe).toBeTrue();
    f
        .vault
        .sendSetListing(
            f.owner,
            9,
            5,
            PROTOCOL_PRICE,
            1,
            1,
            DiscountSchedule {},
            true,
            false,
        );
    net.send(f.vault.address, OutMessage { messageCell: canceledProbe });
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Paused);
    expect(f.vault.vaultRuntime().publishAfterProbe).toBeFalse();
    expect(f.vault.listingPolicy().autoRelist).toBeTrue();
    expect(f.vault.listingPolicy().revision).toEqual(6);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    f.vault.sendWithdrawNft(f.owner, 10, 6, { value: withdrawBudget() });
    expect(protocolNftOwner()).toEqual(f.owner);
}

get fun `test SetListing rejects invalid terms stale revisions and publishing before deposit`() {
    val f = protocolSetup(false, false);
    val policy = f.vault.listingPolicy().toCell().hash();
    expect(
        f
            .vault
            .sendSetListing(
                f.owner,
                1,
                0,
                0,
                1,
                1,
                DiscountSchedule {},
                true,
                null,
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InvalidTerms });
    expect(
        f
            .vault
            .sendSetListing(
                f.owner,
                2,
                0,
                PROTOCOL_PRICE,
                0,
                0,
                DiscountSchedule {},
                true,
                null,
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InvalidTerms });
    expect(
        f
            .vault
            .sendSetListing(
                f.owner,
                3,
                0,
                PROTOCOL_PRICE,
                1,
                1,
                DiscountSchedule {},
                true,
                true,
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InvalidState });
    expect(f.vault.listingPolicy().toCell().hash()).toEqual(policy);
    f
        .vault
        .sendSetListing(
            f.owner,
            4,
            0,
            PROTOCOL_PRICE,
            1,
            1,
            DiscountSchedule {},
            false,
            null,
        );
    expect(f.vault.listingPolicy().revision).toEqual(1);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.AwaitingDeposit);
    expect(
        f
            .vault
            .sendSetListing(
                f.owner,
                5,
                0,
                PROTOCOL_PRICE,
                1,
                1,
                DiscountSchedule {},
                true,
                null,
            ),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.InvalidRevision });
    expect(protocolNftOwner()).toEqual(f.owner);
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
}

struct SignedProtocolOwner {
    fixture: ProtocolFixture
    keys: KeyPair
}

// SAFETY: Verify the Wallet V4R2 code hash before use.
fun protocolWalletV4Code(): cell asm """
    "te6ccgECFAEAAtQAART/APSkE/S88sgLAQIBIAIDAgFIBAUE+PKDCNcYINMf0x/THwL4I7vyZO1E0NMf0x/T//QE0VFDuvKhUVG68qIF+QFUEGT5EPKj+AAkpMjLH1JAyx9SMMv/UhD0AMntVPgPAdMHIcAAn2xRkyDXSpbTB9QC+wDoMOAhwAHjACHAAuMAAcADkTDjDQOkyMsfEssfy/8QERITAubQAdDTAyFxsJJfBOAi10nBIJJfBOAC0x8hghBwbHVnvSKCEGRzdHK9sJJfBeAD+kAwIPpEAcjKB8v/ydDtRNCBAUDXIfQEMFyBAQj0Cm+hMbOSXwfgBdM/yCWCEHBsdWe6kjgw4w0DghBkc3RyupJfBuMNBgcCASAICQB4AfoA9AQw+CdvIjBQCqEhvvLgUIIQcGx1Z4MesXCAGFAEywUmzxZY+gIZ9ADLaRfLH1Jgyz8gyYBA+wAGAIpQBIEBCPRZMO1E0IEBQNcgyAHPFvQAye1UAXKwjiOCEGRzdHKDHrFwgBhQBcsFUAPPFiP6AhPLassfyz/JgED7AJJfA+ICASAKCwBZvSQrb2omhAgKBrkPoCGEcNQICEekk30pkQzmkD6f+YN4EoAbeBAUiYcVnzGEAgFYDA0AEbjJftRNDXCx+AA9sp37UTQgQFA1yH0BDACyMoHy//J0AGBAQj0Cm+hMYAIBIA4PABmtznaiaEAga5Drhf/AABmvHfaiaEAQa5DrhY/AAG7SB/oA1NQi+QAFyMoHFcv/ydB3dIAYyMsFywIizxZQBfoCFMtrEszMyXP7AMhAFIEBCPRR8qcCAHCBAQjXGPoA0z/IVCBHgQEI9FHyp4IQbm90ZXB0gBjIywXLAlAGzxZQBPoCFMtqEssfyz/Jc/sAAgBsgQEI1xj6ANM/MFIkgQEI9Fnyp4IQZHN0cnB0gBjIywXLAlAFzxZQA/oCE8tqyx8Syz/Jc/sAAAr0AMntVA==" base64>B B>boc PUSHREF
"""

fun signedProtocolOwner(): SignedProtocolOwner {
    var f = protocolSetup(false, false, false);
    val keys = crypto.generateKeyPair();
    val code = protocolWalletV4Code();
    expect(code.hash()).toEqual(0xfeb5ff6820e2ff0d9483e7e0d62c817d846789fb4ae580c878866d959dabd5c0);
    val wallet = AutoDeployAddress {
        workchain: BASECHAIN,
        stateInit: {
            code,
            data: beginCell()
                .storeUint(0, 32)
                .storeUint(698983191, 32)
                .storeUint(keys.publicKey, 256)
                .storeUint(0, 1)
                .endCell(),
        },
    };
    val owner = wallet.calculateAddress();
    prepareProtocolAccount(owner);
    expect(
        net.send(
            f.alice.address,
            createMessage({
                dest: wallet,
                value: grams("10"),
                bounce: BounceMode.NoBounce,
            }),
        ),
    ).toHaveSuccessfulDeploy({ to: owner });
    expect(net.runGetMethod<int>(owner, "get_public_key")).toEqual(keys.publicKey);
    protocolMoveNft(f.owner, owner, emptyProtocolPayload(), 0);
    expect(protocolNftOwner()).toEqual(owner);
    f.owner = owner;
    f.vault = RentalVault.fromAddress(f.factory.vaultAddress(owner, f.create.request.load()));
    prepareProtocolAccount(f.vault.address);
    return { fixture: f, keys };
}

fun protocolOwnerRequest(
    s: SignedProtocolOwner,
    messages: array<OutMessage>,
    invalidSignature: bool = false,
): ExternalInMessage {
    assert (messages.size() > 0 && messages.size() <= 4) throw 999;
    val seqno = net.runGetMethod<int>(s.fixture.owner, "seqno");
    var payload = beginCell()
        .storeUint(698983191, 32)
        .storeUint(blockchain.now() + 300, 32)
        .storeUint(seqno, 32)
        .storeUint(0, 8);
    var i = 0;
    repeat (messages.size()) {
        payload
            .storeUint(SEND_MODE_PAY_FEES_SEPARATELY | SEND_MODE_IGNORE_ERRORS, 8)
            .storeRef(messages.get(i).messageCell);
        i += 1;
    }
    val unsigned = payload.endCell();
    val signer = invalidSignature ? crypto.generateKeyPair().privateKey : s.keys.privateKey;
    val signed = beginCell()
        .storeSlice(crypto.sign(signer, unsigned))
        .storeSlice(unsigned.beginParse())
        .toSlice();
    return net.createExternalMessage(s.fixture.owner, signed as RemainingBitsAndRefs);
}

fun expectOwnerBatch(s: SignedProtocolOwner, root: SendResult, before: int, count: int) {
    expect(
        root.tx.load().loadInMsg<RemainingBitsAndRefs>().info is TlbExternalInMessageInfo,
    ).toBeTrue();
    expect(root.outMessages.size()).toEqual(count);
    expect(net.runGetMethod<int>(s.fixture.owner, "seqno")).toEqual(before + 1);
}

fun predeployProtocolVault(f: ProtocolFixture) {
    val config = f.factory.factoryInfo();
    val request = f.create.request.load();
    val vault = RentalVault.fromStorage({
        identity: VaultIdentity {
            factory: f.factory.address,
            owner: f.owner,
            nft: f.nft,
            nonce: request.nonce,
        }.toCell(),
        config: VaultConfig {
            protocolFeeRelay: f.feeRelay.address,
            networkId: config.networkId,
            version: config.version,
            leaseCode: config.leaseCode,
        }.toCell(),
        policy: request.policy,
    });
    expect(vault.address).toEqual(f.vault.address);
    expect(
        vault.deploy(f.bob.address, { value: vaultSeedValue() }),
    ).toHaveSuccessfulDeploy({ to: vault.address });
    expect(vault.vaultRuntime().factoryConfirmed).toBeFalse();
}

fun protocolDepositMessages(f: ProtocolFixture, underfundCreate: bool = false): array<OutMessage> {
    return [
        createMessage({
            dest: f.factory.address,
            value: f.factory.minimumValue(0x52460001) - (underfundCreate ? 1 : 0),
            bounce: BounceMode.NoBounce,
            body: f.create,
        }),
        createMessage({
            dest: f.nft,
            value: nftValue(),
            bounce: BounceMode.Only256BitsOfBody,
            body: protocolNftBody(
                1002001,
                f.vault.address,
                f.owner,
                nftForwardValue(),
                emptyProtocolPayload(),
            ),
        }),
    ];
}

fun deliverSignedDeposit(s: SignedProtocolOwner, nftFirst: bool, predeploy: bool = true) {
    val f = s.fixture;
    if (predeploy) {
        predeployProtocolVault(f);
    }
    val input = protocolOwnerRequest(s, protocolDepositMessages(f));
    val cursor = testing.createExternalTraceIterationCursor(input);
    val root = cursor.executeN(1).at(0);
    cursor.close();
    expectOwnerBatch(s, root, 0, 2);
    val first = nftFirst ? 1 : 0;
    net.send(f.owner, OutMessage { messageCell: root.outMessages.get(first) });
    if (nftFirst && predeploy) {
        expect(protocolNftOwner()).toEqual(f.vault.address);
        expect(f.vault.vaultRuntime().factoryConfirmed).toBeFalse();
        expectRejectedRentUnchanged(f, protocolRent(f, 1002002).toCell());
    }
    net.send(f.owner, OutMessage { messageCell: root.outMessages.get(1 - first) });
    expect(f.factory.vaultRecord(vaultId(f.vault.vaultIdentity()))!.ready).toBeTrue();
    expect(f.vault.vaultRuntime().factoryConfirmed).toBeTrue();
    if (!predeploy && nftFirst) {
        expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.AwaitingDeposit);
        expect(
            f
                .vault
                .sendRecoverVault(f.bob.address, 2, { value: f.vault.minimumValue(0x52560007, 0) }),
        ).toHaveSuccessfulTx<NftExcesses>({ to: f.vault.address });
    }
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Ready);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(net.runGetMethod<int>(f.owner, "seqno")).toEqual(1);
    expect(net.sendExternal(input)).toBeNotAccepted();
}

fun protocolExitMessages(s: SignedProtocolOwner, withdrawFirst: bool): array<OutMessage> {
    val f = s.fixture;
    val withdrawal = createMessage({
        dest: f.vault.address,
        value: withdrawBudget(),
        bounce: BounceMode.Only256BitsOfBody,
        body: WithdrawNft {
            queryId: 2,
            revision: f.vault.listingPolicy().revision,
        },
    });
    val payment = createMessage({
        dest: f.vault.address,
        value: accountingBudget(),
        bounce: BounceMode.Only256BitsOfBody,
        body: WithdrawProfit { queryId: 3 },
    });
    return withdrawFirst ? [withdrawal, payment] : [payment, withdrawal];
}

fun signedOwnerExit(s: SignedProtocolOwner, withdrawFirst: bool, price: coins) {
    val f = s.fixture;
    val before = net.runGetMethod<int>(f.owner, "seqno");
    val input = protocolOwnerRequest(s, protocolExitMessages(s, withdrawFirst));
    val result = net.sendExternal(input).unwrap();
    expectOwnerBatch(s, result.at(0), before, 2);
    expect(result).toHaveAllSuccessfulTxs();
    expect(result).toHaveSuccessfulTx({ from: f.vault.address, to: f.owner, value: ownerProceeds(
            price,
        ) });
    expect(protocolNftOwner()).toEqual(f.owner);
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    expect(f.vault.vaultMoney().lockedRent).toEqual(0);
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.AwaitingDeposit);
    expect(net.sendExternal(input)).toBeNotAccepted();
}

fun signedWithdrawalLifecycle(nftFirst: bool, withdrawFirst: bool) {
    val s = signedProtocolOwner();
    val f = s.fixture;
    deliverSignedDeposit(s, nftFirst);
    val setting = createMessage({
        dest: f.vault.address,
        value: accountingBudget(),
        bounce: BounceMode.Only256BitsOfBody,
        body: SetListing {
            queryId: 1,
            revision: 0,
            pricePerDay: 2 * PROTOCOL_PRICE / 2,
            minDays: 2,
            maxDays: 2,
            discounts: {},
            autoRelist: false,
            listed: true,
        },
    });
    val configured = net.sendExternal(protocolOwnerRequest(s, [setting])).unwrap();
    expectOwnerBatch(s, configured.at(0), 1, 1);
    expect(f.vault.listingPolicy().revision).toEqual(1);
    val lease = protocolStart(f, f.alice.address, 1002003);
    protocolFinish(f, lease);
    signedOwnerExit(s, withdrawFirst, 2 * PROTOCOL_PRICE);
}

get fun `test signed batch creates and deposits then withdraws and pays with one signature each`() {
    signedWithdrawalLifecycle(false, true);
}

get fun `test signed batch also works with NFT delivery first and payout before withdrawal`() {
    signedWithdrawalLifecycle(true, false);
}

get fun `test signed batch missing deposit notification is recovered without another owner signature`() {
    val s = signedProtocolOwner();
    deliverSignedDeposit(s, true, false);
    val lease = protocolStart(s.fixture, s.fixture.alice.address, 1002004);
    protocolFinish(s.fixture, lease);
    expect(net.runGetMethod<int>(s.fixture.owner, "seqno")).toEqual(1);
    signedOwnerExit(s, true, PROTOCOL_PRICE);
}

get fun `test signed batch rejects an invalid signature before moving NFT or creating the vault`() {
    val s = signedProtocolOwner();
    val f = s.fixture;
    expect(
        net.sendExternal(protocolOwnerRequest(s, protocolDepositMessages(f), true)),
    ).toBeNotAccepted();
    expect(net.runGetMethod<int>(f.owner, "seqno")).toEqual(0);
    expect(protocolNftOwner()).toEqual(f.owner);
    expect(
        f
            .factory
            .vaultRecord(
                vaultId(VaultIdentity {
                    factory: f.factory.address,
                    owner: f.owner,
                    nft: f.nft,
                    nonce: 1,
                }),
            ),
    ).toEqual(null);
    deliverSignedDeposit(s, true);
}

get fun `test signed batch failed creation preserves recoverable NFT custody and requires a fresh retry`() {
    val s = signedProtocolOwner();
    val f = s.fixture;
    predeployProtocolVault(f);
    val result = net
        .sendExternal(protocolOwnerRequest(s, protocolDepositMessages(f, true)))
        .unwrap();
    expectOwnerBatch(s, result.at(0), 0, 2);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(f.vault.vaultRuntime().factoryConfirmed).toBeFalse();
    expectRejectedRentUnchanged(f, protocolRent(f, 1002005).toCell());
    val retry = createMessage({
        dest: f.factory.address,
        value: f.factory.minimumValue(0x52460001),
        bounce: BounceMode.NoBounce,
        body: f.create,
    });
    val recovered = net.sendExternal(protocolOwnerRequest(s, [retry])).unwrap();
    expectOwnerBatch(s, recovered.at(0), 1, 1);
    expect(f.vault.vaultRuntime().factoryConfirmed).toBeTrue();
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Ready);
    val lease = protocolStart(f, f.alice.address, 1002006);
    protocolFinish(f, lease);
    signedOwnerExit(s, true, PROTOCOL_PRICE);
}

get fun `test signed batch already paid credit does not prevent withdrawing the NFT`() {
    val s = signedProtocolOwner();
    val f = s.fixture;
    deliverSignedDeposit(s, true);
    val lease = protocolStart(f, f.alice.address, 1002007);
    protocolFinish(f, lease);
    expect(
        f.vault.sendWithdrawProfit(f.bob.address, 1, { value: accountingBudget() }),
    ).toHaveSuccessfulTx({ from: f.vault.address, to: f.owner, value: PROTOCOL_OWNER_PRICE });
    val result = net.sendExternal(protocolOwnerRequest(s, protocolExitMessages(s, false))).unwrap();
    expectOwnerBatch(s, result.at(0), 1, 2);
    expect(result).toHaveFailedTx<WithdrawProfit>({ to: f
            .vault
            .address, exitCode: ProtocolErrors.NothingDue });
    expect(result).toHaveSuccessfulTx<WithdrawNft>({ to: f.vault.address });
    expect(
        result.findTransaction({ from: f.vault.address, to: f.owner, value: PROTOCOL_OWNER_PRICE }),
    ).toEqual(null);
    expect(protocolNftOwner()).toEqual(f.owner);
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
}

get fun `test signed batch early withdrawal fails while paying the owner without interrupting the rental`() {
    val s = signedProtocolOwner();
    val f = s.fixture;
    deliverSignedDeposit(s, false);
    val lease = protocolStart(f, f.alice.address, 1002008);
    val expiry = lease.leaseState().expiresAt;
    val result = net.sendExternal(protocolOwnerRequest(s, protocolExitMessages(s, true))).unwrap();
    expectOwnerBatch(s, result.at(0), 1, 2);
    expect(result).toHaveFailedTx<WithdrawNft>({ to: f
            .vault
            .address, exitCode: ProtocolErrors.InvalidState });
    expect(result).toHaveSuccessfulTx<WithdrawProfit>({ to: f.vault.address });
    expect(result).toHaveSuccessfulTx({ from: f
            .vault
            .address, to: f.owner, value: PROTOCOL_OWNER_PRICE });
    expect(protocolNftOwner()).toEqual(lease.address);
    expect(lease.leaseState().phase).toEqual(LeasePhase.Active);
    expect(lease.leaseState().expiresAt).toEqual(expiry);
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    protocolFinish(f, lease);
    val withdrawal = protocolExitMessages(s, true).get(0);
    val exit = net.sendExternal(protocolOwnerRequest(s, [withdrawal])).unwrap();
    expectOwnerBatch(s, exit.at(0), 2, 1);
    expect(exit).toHaveAllSuccessfulTxs();
    expect(protocolNftOwner()).toEqual(f.owner);
}

get fun `test signed batch wallet funding skips creation without losing recoverable NFT custody`() {
    val s = signedProtocolOwner();
    val f = s.fixture;
    predeployProtocolVault(f);
    setRefundTestBalance(f.owner, grams("0.05"));
    val result = net.sendExternal(protocolOwnerRequest(s, protocolDepositMessages(f))).unwrap();
    expectOwnerBatch(s, result.at(0), 0, 1);
    expect(result.findTransaction<CreateVault>({ to: f.factory.address })).toEqual(null);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(f.vault.vaultRuntime().factoryConfirmed).toBeFalse();
    expect(f.factory.vaultRecord(vaultId(f.vault.vaultIdentity()))).toEqual(null);
    expectRejectedRentUnchanged(f, protocolRent(f, 1002009).toCell());
    storageRecoveryTopUp(f.bob.address, f.owner, grams("0.2"));
    val retry = createMessage({
        dest: f.factory.address,
        value: f.factory.minimumValue(0x52460001),
        bounce: BounceMode.NoBounce,
        body: f.create,
    });
    val recovered = net.sendExternal(protocolOwnerRequest(s, [retry])).unwrap();
    expectOwnerBatch(s, recovered.at(0), 1, 1);
    expect(f.factory.vaultRecord(vaultId(f.vault.vaultIdentity()))!.ready).toBeTrue();
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Ready);
    val lease = protocolStart(f, f.alice.address, 1002010);
    protocolFinish(f, lease);
    signedOwnerExit(s, true, PROTOCOL_PRICE);
}

get fun `test signed batch withdrawal and owner payout preserve another renter refund`() {
    val s = signedProtocolOwner();
    val f = s.fixture;
    deliverSignedDeposit(s, false);
    adversarialAbort(f, f.alice.address, 1002011);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
    val listing = createMessage({
        dest: f.vault.address,
        value: accountingBudget(),
        bounce: BounceMode.Only256BitsOfBody,
        body: SetListing {
            queryId: 1,
            revision: f.vault.listingPolicy().revision,
            pricePerDay: PROTOCOL_PRICE / 1,
            minDays: 1,
            maxDays: 1,
            discounts: {},
            autoRelist: false,
            listed: true,
        },
    });
    val configured = net.sendExternal(protocolOwnerRequest(s, [listing])).unwrap();
    expectOwnerBatch(s, configured.at(0), 1, 1);
    val lease = protocolStart(f, f.bob.address, 1002012);
    protocolFinish(f, lease);
    signedOwnerExit(s, true, PROTOCOL_PRICE);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
    expect(f.vault.vaultMoney().refunds.get(f.alice.address).loadValue()).toEqual(PROTOCOL_PRICE);
    expect(testing.getAccountBalance(f.vault.address) >= PROTOCOL_PRICE + P_RESERVE).toBeTrue();
    expect(
        f.vault.sendClaimRefund(f.bob.address, 2, f.alice.address, { value: accountingBudget() }),
    ).toHaveSuccessfulTx({ from: f.vault.address, to: f.alice.address, value: PROTOCOL_PRICE });
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
    expect(net.runGetMethod<int>(f.owner, "seqno")).toEqual(3);
    expect(protocolNftOwner()).toEqual(f.owner);
}

fun failLeaseClose(from: address, response: cell, lease: RentalLease): SendResultList {
    val original = testing.getConfig();
    var expensive = original;
    var forwarding = expensive.getMsgForwardPrices(BASECHAIN);
    forwarding.lumpPrice = grams("1") as uint64;
    expensive.setMsgForwardPrices(forwarding, BASECHAIN);
    expect(testing.setConfig(expensive)).toBeTrue();
    val trace = net.send(from, OutMessage { messageCell: response });
    expect(testing.setConfig(original)).toBeTrue();
    expect(lease.leaseState().phase).toEqual(LeasePhase.Closed);
    expect(lease.leaseState().pendingQuery).toEqual(0);
    expect(testing.getAccountBalance(lease.address) > 0).toBeTrue();
    return trace;
}

fun deferFinalExcess(f: ProtocolFixture, lease: RentalLease): cell {
    testing.setNow(lease.leaseState().expiresAt);
    val ending = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: lease.address,
            value: lease.minimumValue(0x524c0005),
            bounce: BounceMode.NoBounce,
            body: FinishLease { queryId: 1 },
        }),
    );
    val root = ending.executeN(1).at(0);
    val steps = ending.executeTill<NftTransfer>({ to: f.nft });
    val nft = steps.at(steps.size() - 1);
    ending.close();
    net.send(lease.address, OutMessage { messageCell: root.outMessages.get(2) });
    net.send(lease.address, OutMessage { messageCell: root.outMessages.get(1) });
    net.send(f.nft, OutMessage { messageCell: nft.outMessages.get(0) });
    expect(lease.leaseState().phase).toEqual(LeasePhase.Closed);
    expect(lease.leaseState().pendingQuery >> 56).toEqual(2);
    expect(protocolNftOwner(f.nft)).toEqual(f.vault.address);
    return nft.outMessages.get(1);
}

fun finishWithFailedClose(f: ProtocolFixture, lease: RentalLease) {
    val excess = deferFinalExcess(f, lease);
    failLeaseClose(f.nft, excess, lease);
}

fun expectVaultSolvent(f: ProtocolFixture) {
    val money = f.vault.vaultMoney();
    expect(
        testing.getAccountBalance(f.vault.address) >=
            money.lockedRent + money.ownerDue + money.totalRefunds + P_RESERVE,
    ).toBeTrue();
}

get fun `test final close drains the lease to its renter and deletes the account at exact budgets`() {
    val f = protocolSetup(false);
    val lease = protocolStart(f, f.alice.address, 997001);
    testing.setNow(lease.leaseState().expiresAt);
    val trace = lease.sendFinishLease(f.bob.address, 1, { value: lease.minimumValue(0x524c0005) });
    expect(trace).toHaveSuccessfulTx({ from: lease.address, to: f.alice.address });
    expectProtocolLeaseDeleted(lease);
    var destroyed = false;
    var i = 0;
    repeat (trace.size()) {
        val tx = trace.at(i).tx.load();
        val description = tx.description.load();
        if (tx.getAccountAddress() == lease.address && description is TlbTransOrd) {
            destroyed = destroyed || description.destroyed;
        }
        i += 1;
    }
    expect(destroyed).toBeTrue();
    var getterError = 0;
    try {
        lease.getPublicKey();
    } catch (error) {
        getterError = error;
    }
    expect(getterError).toEqual(CANNOT_RUN_GET_METHOD_OF_UNDEPLOYED_CONTRACT);
    val receipt = protocolLeaseReceipt(f, lease);
    expect(receipt.terminal && receipt.returned && receipt.accounted).toBeTrue();
    expect(receipt.decision).toEqual(LeaseDecision.Activated);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expectVaultSolvent(f);
    storageRecoveryPayAndWithdraw(f);
}

get fun `test final close waits for matching NFT excess after an early vault confirmation`() {
    val f = protocolSetup(false);
    val lease = protocolStart(f, f.alice.address, 997002);
    val excess = deferFinalExcess(f, lease);
    val pending = lease.leaseState().pendingQuery;
    lease.sendNftExcesses(f.nft, pending ^ 1, { value: grams("0.01") });
    expect(lease.leaseState().pendingQuery).toEqual(pending);
    expect(lease.leaseState().phase).toEqual(LeasePhase.Closed);
    expect(testing.getAccountBalance(lease.address) > 0).toBeTrue();
    net.send(f.nft, OutMessage { messageCell: excess });
    expectProtocolLeaseDeleted(lease);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expectVaultSolvent(f);
    storageRecoveryPayAndWithdraw(f);
}

get fun `test final close without an NFT response stays funded and reconcile resolves its probe`() {
    val f = protocolSetup(false);
    val lease = protocolStart(f, f.alice.address, 997003);
    deferFinalExcess(f, lease);
    val pending = lease.leaseState().pendingQuery;
    expect(lease.sendClaimLeaseSurplus(f.bob.address, 1)).toHaveFailedTx({
        to: lease.address,
        exitCode: ProtocolErrors.InvalidState,
    });
    expect(lease.leaseState().pendingQuery).toEqual(pending);
    val trace = lease.sendReconcileLease(
        f.bob.address,
        2,
        { value: lease.minimumValue(0x524c0007) },
    );
    expect(trace).toHaveSuccessfulTx({ from: lease.address, to: f.alice.address });
    expectProtocolLeaseDeleted(lease);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expectVaultSolvent(f);
    storageRecoveryPayAndWithdraw(f);
}

get fun `test final close historical confirmation and stale excess cannot close a new recovery operation`() {
    val f = protocolSetup(false);
    val lease = protocolStart(f, f.alice.address, 997004);
    val oldExcess = deferFinalExcess(f, lease);
    val oldQuery = lease.leaseState().pendingQuery;
    lease.sendReconcileLease(f.bob.address, 1, { value: lease.minimumValue(0x524c0007) });
    expectProtocolLeaseDeleted(lease);
    protocolMoveNft(f.vault.address, lease.address, emptyProtocolPayload(), 0);
    expect(protocolNftOwner()).toEqual(lease.address);
    val money = f.vault.vaultMoney().toCell().hash();
    val recovery = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: f.vault.address,
            value: f.vault.minimumValue(0x5256000a, 0),
            bounce: BounceMode.NoBounce,
            body: RecoverLease {
                queryId: 2,
                sequence: 1,
            },
        }),
    );
    val steps = recovery.executeTill<RestoreLease>({ to: lease.address });
    val restored = steps.at(steps.size() - 1);
    recovery.close();
    val pending = lease.leaseState().pendingQuery;
    expect(pending != oldQuery).toBeTrue();
    expect(pending >> 56).toEqual(2);
    net.send(lease.address, OutMessage { messageCell: restored.outMessages.get(1) });
    expect(lease.leaseState().phase).toEqual(LeasePhase.Closed);
    expect(lease.leaseState().pendingQuery).toEqual(pending);
    expect(protocolNftOwner()).toEqual(lease.address);
    net.send(f.nft, OutMessage { messageCell: oldExcess });
    expect(lease.leaseState().pendingQuery).toEqual(pending);
    expect(protocolNftOwner()).toEqual(lease.address);
    val trace = net.send(lease.address, OutMessage { messageCell: restored.outMessages.get(0) });
    expect(trace).toHaveSuccessfulTx({ from: lease.address, to: f.alice.address });
    expectProtocolLeaseDeleted(lease);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    expectVaultSolvent(f);
    storageRecoveryPayAndWithdraw(f);
}

get fun `test final close historic duplicate confirmation bounces without changing vault credits`() {
    val f = protocolSetup(false);
    val lease = protocolStart(f, f.alice.address, 997005);
    protocolFinish(f, lease);
    val receipt = protocolLeaseReceipt(f, lease);
    val money = f.vault.vaultMoney().toCell().hash();
    val trace = f
        .vault
        .sendLeaseReport(
            lease.address,
            1,
            receipt.identity.hash(),
            receipt.decision,
            receipt.startedAt,
            receipt.expiresAt,
            true,
            { value: messageValue() },
        );
    expect(trace).toHaveTx({ from: lease.address, to: f.vault.address, bounced: true });
    expectProtocolLeaseDeleted(lease);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    expectVaultSolvent(f);
    storageRecoveryPayAndWithdraw(f);
}

get fun `test final close TON to a deleted lease bounces or is swept through RecoverLease`() {
    val f = protocolSetup(false);
    val lease = protocolStart(f, f.alice.address, 997006);
    protocolFinish(f, lease);
    val money = f.vault.vaultMoney().toCell().hash();
    val bounce = net.send(
        f.bob.address,
        createMessage({
            dest: lease.address,
            value: grams("0.2"),
            bounce: BounceMode.Only256BitsOfBody,
        }),
    );
    expect(bounce).toHaveSuccessfulTx({ from: lease.address, to: f.bob.address });
    expectProtocolLeaseDeleted(lease);
    storageRecoveryTopUp(f.bob.address, lease.address, grams("0.2"));
    expect(testing.isDeployed(lease.address)).toBeFalse();
    expect(testing.getAccountBalance(lease.address)).toEqual(grams("0.2"));
    val trace = f
        .vault
        .sendRecoverLease(f.bob.address, 1, 1, { value: f.vault.minimumValue(0x5256000a, 0) });
    expect(trace).toHaveSuccessfulTx({ from: lease.address, to: f.alice.address });
    expectProtocolLeaseDeleted(lease);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expectVaultSolvent(f);
    storageRecoveryPayAndWithdraw(f);
}

fun actorFees(trace: SendResultList, actor: address, forwarding: bool = true): coins {
    var fees: coins = 0;
    var i = 0;
    repeat (trace.size()) {
        val tx = trace.at(i).tx.load();
        if (tx.getAccountAddress() == actor) {
            fees += tx.totalFees.grams;
            val description = tx.description.load();
            if (forwarding && description is TlbTransOrd) {
                if (description.action is TlbJust<Cell<TlbTrActionPhase>>) {
                    val action = description.action.value.load();
                    if (action.success) {
                        fees += action.totalFwdFees.unwrapOr(grams("0")) -
                            action.totalActionFees.unwrapOr(grams("0"));
                    }
                }
                if (description.bounce is TlbJust<TlbTrBouncePhase>) {
                    val bounce = description.bounce.value;
                    if (bounce is TlbTrBounceOk) {
                        fees += bounce.fwdFees;
                    }
                }
            }
        }
        i += 1;
    }
    return fees;
}

get fun `test actor fees exclude rolled back forwarding fees and retain actual bounce fees`() {
    val f = protocolSetup(false);
    var shard = testing.getShardAccount(f.vault.address)!;
    var account = shard.account.load();
    assert (account is TlbAccountInfo) throw 999;
    var active = account.storage.state;
    assert (active is TlbAccountStateActive) throw 999;
    var state = VaultState.fromCell(active.stateInit.data!);
    var runtime = state.runtime.load();
    val graph = beginCell().storeRef(active.stateInit.code!).storeRef(state.toCell()).endCell();
    val (cells, _, _) = graph.calculateSizeStrict(100000);
    var key = 0;
    repeat ((65535 - cells) / 2) {
        key += 1;
        runtime.usedProofKeys.set(beginCell().storeUint(key, 64).endCell().hash(), true);
    }
    state.runtime = runtime.toCell();
    active.stateInit.data = state.toCell();
    val fullGraph = beginCell().storeRef(active.stateInit.code!).storeRef(state.toCell()).endCell();
    val (fullCells, _, _) = fullGraph.calculateSizeStrict(100000);
    expect(fullCells > 65520 && fullCells <= 65535).toBeTrue();
    account.storage.state = active;
    shard.account = (account as TlbAccount).toCell();
    testing.setShardAccount(f.vault.address, shard);
    val money = f.vault.vaultMoney();
    val before = testing.getAccountBalance(f.vault.address);
    val rent = protocolRent(f, 1314001);
    val budget = PROTOCOL_PRICE + rentBudget(build("RentalLease"));
    val trace = f.vault.sendAny(f.bob.address, rent.toCell(), { value: budget, bounce: true });
    expect(trace).toHaveTx({ to: f.vault.address, success: false });
    val tx = trace.at(0).tx.load();
    val description = tx.description.load();
    assert (description is TlbTransOrd) throw 999;
    val compute = description.computePh;
    assert (compute is TlbTrComputeVm) throw 999;
    expect(compute.data.load().exitCode).toEqual(0);
    val action = description.action.unwrap().load();
    expect(action.success).toBeFalse();
    expect(action.resultCode).toEqual(50);
    expect(
        action.totalFwdFees.unwrapOr(grams("0")) > action.totalActionFees.unwrapOr(grams("0")),
    ).toBeTrue();
    val bounce = description.bounce.unwrap();
    assert (bounce is TlbTrBounceOk) throw 999;
    expect(actorFees(trace, f.vault.address)).toEqual(tx.totalFees.grams + bounce.fwdFees);
    expect(actorFees(trace, f.vault.address, false)).toEqual(tx.totalFees.grams);
    expect(trace.at(0).outMessages.size()).toEqual(1);
    expect(trace).toHaveTx({
        from: f.vault.address,
        to: f.bob.address,
        bounced: true,
        value: budget - actorFees(trace, f.vault.address),
    });
    expect(testing.getAccountBalance(f.vault.address)).toEqual(before);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money.toCell().hash());
    expect(f.vault.vaultRuntime().toCell().hash()).toEqual(runtime.toCell().hash());
    expect(protocolNftOwner()).toEqual(f.vault.address);
}

fun confirmationCount(trace: SendResultList, f: ProtocolFixture, lease: RentalLease): int {
    var confirmations = 0;
    var i = 0;
    repeat (trace.size()) {
        val tx = trace.at(i);
        if (tx.tx.load().getAccountAddress() == f.vault.address) {
            var j = 0;
            repeat (tx.outMessages.size()) {
                val message = TlbMessageRelaxedGeneric.fromCell(tx.outMessages.get(j));
                val opcode = message.loadOpcode();
                if (message.info.dest == lease.address && opcode != null && opcode == 0x524c0008) {
                    confirmations += 1;
                }
                j += 1;
            }
        }
        i += 1;
    }
    return confirmations;
}

fun normalFinishAccounting(multiplier: uint32) {
    val f = protocolSetup(false);
    val original = testing.getConfig();
    var scenario = original;
    var gas = scenario.getGasPrices(BASECHAIN);
    gas.other.gasPrice *= multiplier;
    scenario.setGasPrices(gas, BASECHAIN);
    expect(testing.setConfig(scenario)).toBeTrue();
    val lease = protocolStart(f, f.alice.address, 998001);
    val cycle = protocolLeaseReceipt(f, lease);
    val vaultBefore = testing.getAccountBalance(f.vault.address);
    val leaseBefore = testing.getAccountBalance(lease.address);
    val nftBefore = testing.getAccountBalance(f.nft);
    val renterBefore = testing.getAccountBalance(f.alice.address);
    testing.setNow(lease.leaseState().expiresAt);
    val budget = lease.minimumValue(0x524c0005);
    val trace = lease.sendFinishLease(f.bob.address, 1, { value: budget });
    println(
        "finish gas={} confirmations={} vaultDelta={:gram}",
        multiplier,
        confirmationCount(trace, f, lease),
        testing.getAccountBalance(f.vault.address) - vaultBefore,
    );
    expect(confirmationCount(trace, f, lease)).toEqual(1);
    expect(
        trace.findTransaction({ from: f.vault.address, to: lease.address, opcode: 0x524c0004 }),
    ).toEqual(null);
    expect(
        trace.findTransaction({ from: lease.address, to: f.vault.address, bounced: true }),
    ).toEqual(null);
    expectProtocolLeaseDeleted(lease);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    val money = f.vault.vaultMoney();
    expect(money.ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(money.totalRefunds + money.lockedRent).toEqual(0);
    val expectedVault = money.ownerDue + max(P_RESERVE, cycle.gasBaseline);
    expect(testing.getAccountBalance(f.vault.address) - vaultBefore).toEqual(
        expectedVault - vaultBefore,
    );
    val nftDelta = testing.getAccountBalance(f.nft) - nftBefore;
    val returned = trace.findTransaction({ from: lease.address, to: f.bob.address })!;
    val callerRefund = returned.loadInMsg<RemainingBitsAndRefs>().info;
    assert (callerRefund is TlbInternalMessage) throw 999;
    val networkFees = actorFees(trace, lease.address) + actorFees(trace, f.vault.address) +
        actorFees(trace, f.nft);
    val expectedRenter = leaseBefore + budget - callerRefund.value.grams - networkFees -
        (expectedVault - vaultBefore) -
        nftDelta;
    val renterReceived = testing.getAccountBalance(f.alice.address) - renterBefore +
        actorFees(trace, f.alice.address, false);
    expect(renterReceived).toEqual(expectedRenter);
    expect(renterReceived > 0).toBeTrue();
    println(
        "finish gas={} renterRefund={:gram} vaultDelta={:gram} networkFees={:gram}",
        multiplier,
        renterReceived,
        expectedVault - vaultBefore,
        networkFees,
    );
    expect(testing.setConfig(original)).toBeTrue();
    storageRecoveryPayAndWithdraw(f);
}

get fun `test normal finish has one confirmation and exact renter refund without vault leakage`() {
    normalFinishAccounting(1);
}

get fun `test normal finish has one confirmation and exact renter refund with fivefold gas`() {
    normalFinishAccounting(5);
}

fun finalResponsePair(excessFirst: bool) {
    val f = protocolSetup(false);
    val lease = protocolStart(f, f.alice.address, 998002);
    val excess = deferFinalExcess(f, lease);
    val pending = lease.leaseState().pendingQuery;
    val money = f.vault.vaultMoney().toCell().hash();
    val response = createMessage({
        dest: lease.address,
        value: grams("0.01"),
        bounce: BounceMode.NoBounce,
        body: mutationBounceBody(pending),
    });
    var bounced = TlbMessageRelaxedGeneric.fromCell(response.messageCell);
    bounced.info.src = f.nft as any_address;
    bounced.info.bounced = true;
    val bounceCell = bounced.toCell() as cell;
    val first = excessFirst ? excess : bounceCell;
    val second = excessFirst ? bounceCell : excess;
    val closed = net.send(f.nft, OutMessage { messageCell: first });
    expect(leaseRefundCount(closed, f, lease)).toEqual(1);
    expectProtocolLeaseDeleted(lease);
    val renterAfter = testing.getAccountBalance(f.alice.address);
    val repeated = net.send(f.nft, OutMessage { messageCell: second });
    expect(leaseRefundCount(repeated, f, lease)).toEqual(0);
    expect(testing.isDeployed(lease.address)).toBeFalse();
    expect(testing.getAccountBalance(f.alice.address)).toEqual(renterAfter);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    f.vault.sendRecoverLease(f.bob.address, 1, 1, { value: f.vault.minimumValue(0x5256000a, 0) });
    expectProtocolLeaseDeleted(lease);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    storageRecoveryPayAndWithdraw(f);
}

fun leaseRefundCount(trace: SendResultList, f: ProtocolFixture, lease: RentalLease): int {
    var count = 0;
    var i = 0;
    repeat (trace.size()) {
        val tx = trace.at(i).tx.load();
        if (tx.getAccountAddress() == f.alice.address) {
            val info = tx.loadInMsg<RemainingBitsAndRefs>().info;
            if (info is TlbInternalMessage && info.src == lease.address) {
                count += 1;
            }
        }
        i += 1;
    }
    return count;
}

get fun `test final close excess then bounce for one query cannot pay or close twice`() {
    finalResponsePair(true);
}

get fun `test final close bounce then excess for one query cannot pay or close twice`() {
    finalResponsePair(false);
}

fun holdFinishMessages(f: ProtocolFixture, lease: RentalLease): SendResult {
    testing.setNow(lease.leaseState().expiresAt);
    val cursor = testing.createTraceIterationCursor(
        f.bob.address,
        createMessage({
            dest: lease.address,
            value: lease.minimumValue(0x524c0005),
            bounce: BounceMode.NoBounce,
            body: FinishLease { queryId: 1 },
        }),
    );
    val root = cursor.executeN(1).at(0);
    cursor.close();
    net.send(lease.address, OutMessage { messageCell: root.outMessages.get(2) });
    return root;
}

fun recreateGapVault(f: ProtocolFixture, key: uint256) {
    f
        .factory
        .sendRetryCreateVault(
            f.bob.address,
            60,
            key,
            { value: f.factory.minimumValue(0x52460002) },
        );
    expect(f.vault.vaultMoney().lockedRent).toEqual(0);
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
}

fun expectBounceRenterRefund(
    f: ProtocolFixture,
    lease: RentalLease,
    trace: SendResultList,
    sender: address,
    balanceBefore: coins,
    renterBefore: coins,
    retained: coins,
) {
    val returned = trace.findTransaction({ from: sender, to: lease.address, bounced: true })!;
    val incoming = returned.loadInMsg<RemainingBitsAndRefs>().info;
    assert (incoming is TlbInternalMessage) throw 999;
    val expected = balanceBefore + incoming.value.grams - actorFees(trace, lease.address) -
        retained;
    val received = testing.getAccountBalance(f.alice.address) - renterBefore +
        actorFees(trace, f.alice.address, false);
    expect(received).toEqual(expected);
    expect(received > 0).toBeTrue();
    expect(leaseRefundCount(trace, f, lease)).toEqual(1);
    expect(testing.getAccountBalance(lease.address)).toEqual(retained);
}

get fun `test mutation gap unknown lease keeps its reserve on a genuine late vault bounce`() {
    val f = protocolSetup(false);
    val lease = protocolStart(f, f.alice.address, 999001);
    val identity = lease.leaseIdentity();
    val key = vaultId(f.vault.vaultIdentity());
    expect(
        f.vault.sendWithdrawProfit(f.bob.address, 1, { value: accountingBudget() }),
    ).toHaveTx({
        from: f.vault.address,
        to: f.owner,
        value: PROTOCOL_OWNER_PRICE,
    });
    val held = holdFinishMessages(f, lease);
    storageRecoveryDeleteAccount(f.bob.address, f.vault.address, 1, 100000000000);
    storageRecoveryDeleteAccount(f.bob.address, lease.address, 1, 100000000000);
    testing.setNow(identity.emergencyReturnAt());
    recreateGapVault(f, key);
    val recreated = RentalLease.fromStorage({ identity: identity.toCell() });
    expect(recreated.address).toEqual(lease.address);
    recreated.deploy(f.bob.address, { value: leaseReserve() + grams("0.1") });
    expect(
        recreated.deploy(f.bob.address, { value: leaseReserve() + grams("0.1") }),
    ).toHaveSuccessfulTx({
        to: lease.address,
    });
    val state = lease.leaseState().toCell().hash();
    val credits = f.vault.vaultMoney().toCell().hash();
    val before = testing.getAccountBalance(lease.address);
    val renter = testing.getAccountBalance(f.alice.address);
    val late = net.send(lease.address, OutMessage { messageCell: held.outMessages.get(1) });
    expect(late).toHaveFailedTx<LeaseReport>({ to: f
            .vault
            .address, exitCode: ProtocolErrors.UnknownRecord });
    expectBounceRenterRefund(
        f,
        lease,
        late,
        f.vault.address,
        before,
        renter,
        leaseReserve(),
    );
    expect(testing.isDeployed(lease.address)).toBeTrue();
    expect(lease.leaseState().toCell().hash()).toEqual(state);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(credits);
    expect(protocolNftOwner()).toEqual(lease.address);
    f
        .factory
        .sendRecoverRentalNft(
            f.bob.address,
            2,
            key,
            identity,
            { value: f.factory.minimumValue(0x52460005) },
        );
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(credits);
    vaultRecoveryFinish(f);
}

fun gapLateCloseBounce(fromVault: bool) {
    val f = protocolSetup(false);
    val lease = protocolStart(f, f.alice.address, 999002);
    val key = vaultId(f.vault.vaultIdentity());
    if (fromVault) {
        expect(
            f.vault.sendWithdrawProfit(f.bob.address, 1, { value: accountingBudget() }),
        ).toHaveTx({
            from: f.vault.address,
            to: f.owner,
            value: PROTOCOL_OWNER_PRICE,
        });
    }
    val held = holdFinishMessages(f, lease);
    finishWithFailedClose(f, lease);
    if (fromVault) {
        storageRecoveryDeleteAccount(f.bob.address, f.vault.address, 1, 100000000000);
        recreateGapVault(f, key);
    }
    val credits = f.vault.vaultMoney().toCell().hash();
    val before = testing.getAccountBalance(lease.address);
    val renter = testing.getAccountBalance(f.alice.address);
    val sender = fromVault ? f.vault.address : f.nft;
    val message = held.outMessages.get(fromVault ? 1 : 0);
    val late = net.send(lease.address, OutMessage { messageCell: message });
    if (fromVault) {
        expect(
            late,
        ).toHaveFailedTx<LeaseReport>({ to: sender, exitCode: ProtocolErrors.UnknownRecord });
    } else {
        expect(late).toHaveFailedTx<NftTransfer>({ to: sender, exitCode: 216 });
    }
    expectBounceRenterRefund(
        f,
        lease,
        late,
        sender,
        before,
        renter,
        0,
    );
    expectProtocolLeaseDeleted(lease);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(credits);
    expect(f.vault.vaultMoney().ownerDue).toEqual(
        ownerProceeds(fromVault ? grams("0") : PROTOCOL_PRICE),
    );
    expect(f.vault.vaultMoney().lockedRent + f.vault.vaultMoney().totalRefunds).toEqual(0);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    if (fromVault) {
        vaultRecoveryFinish(f);
    } else {
        storageRecoveryPayAndWithdraw(f);
    }
}

get fun `test mutation gap failed close finishes on a genuine late vault bounce`() {
    gapLateCloseBounce(true);
}

get fun `test mutation gap failed close finishes on a genuine late NFT bounce`() {
    gapLateCloseBounce(false);
}

fun dailyDiscounts(): DiscountSchedule {
    return {
        count: 3,
        first: { fromDays: 3, discountBps: 1000 },
        second: { fromDays: 6, discountBps: 2500 },
        third: { fromDays: 10, discountBps: 4000 },
    };
}

fun dailyListing(
    f: ProtocolFixture,
    pricePerDay: coins,
    minDays: uint16,
    maxDays: uint16,
    discounts: DiscountSchedule = {},
): SendResultList {
    return f
        .vault
        .sendSetListing(
            f.owner,
            1,
            f.vault.listingPolicy().revision,
            pricePerDay,
            minDays,
            maxDays,
            discounts,
            true,
            null,
            { value: accountingBudget() },
        );
}

get fun `test daily pricing without tiers quotes every allowed day and rejects invalid getter days`() {
    val f = protocolSetup();
    expect(dailyListing(f, 1001, 2, 12)).toHaveSuccessfulTx<SetListing>({ to: f.vault.address });
    val policy = f.vault.listingPolicy();
    expect(policy.pricePerDay).toEqual(1001);
    expect(policy.minDays).toEqual(2);
    expect(policy.maxDays).toEqual(12);
    expect(policy.discounts.count).toEqual(0);
    var days: uint16 = 2;
    repeat (11) {
        expect(f.vault.quotePrice(days)).toEqual(1001 * days);
        expect(f.vault.minimumValue(0x52560005, days)).toEqual(
            1001 * days + rentBudget(build("RentalLease")),
        );
        days += 1;
    }
    expect(f.vault.minimumValue(0x52560005, 0)).toEqual(f.vault.minimumValue(0x52560005, 2));
    expect(net.runGetMethodExt<coins>(f.vault.address, "quotePrice", [1])).toHaveExitCode(
        ProtocolErrors.InvalidTerms,
    );
    expect(net.runGetMethodExt<coins>(f.vault.address, "quotePrice", [13])).toHaveExitCode(
        ProtocolErrors.InvalidTerms,
    );
}

get fun `test daily pricing tier boundaries select only the highest matching discount`() {
    val f = protocolSetup();
    expect(dailyListing(f, 10000, 1, 12, dailyDiscounts())).toHaveSuccessfulTx<SetListing>({
        to: f.vault.address,
    });
    val days: array<uint16> = [
        2,
        3,
        4,
        5,
        6,
        7,
        9,
        10,
        11,
        12,
    ];
    val totals = [
        20000,
        27000,
        36000,
        45000,
        45000,
        52500,
        67500,
        60000,
        66000,
        72000,
    ];
    var index = 0;
    repeat (days.size()) {
        expect(f.vault.quotePrice(days.get(index))).toEqual(totals.get(index));
        index += 1;
    }
    expect(f.vault.listingPolicy().discounts.toCell().hash()).toEqual(
        dailyDiscounts().toCell().hash(),
    );
}

get fun `test daily pricing rounds the final price down and accepts the exact nanoton quote`() {
    val f = protocolSetup();
    val tiers: DiscountSchedule = { count: 1, first: { fromDays: 1, discountBps: 3333 } };
    expect(dailyListing(f, 101, 1, 3, tiers)).toHaveSuccessfulTx<SetListing>({ to: f
            .vault
            .address });
    expect(f.vault.quotePrice(1)).toEqual(67);
    expect(f.vault.quotePrice(2)).toEqual(134);
    expect(f.vault.quotePrice(3)).toEqual(202);
    val rent = protocolRent(f, 1100001, 1);
    expect(
        f
            .vault
            .sendAny(
                f.alice.address,
                rent.toCell(),
                { value: f.vault.minimumValue(0x52560005, 1) },
            ),
    ).toHaveSuccessfulTx<LeaseReport>({ to: f.vault.address });
    val lease = predictedProtocolLease(f, rent, f.alice.address);
    expect(lease.leaseIdentity().quote.load().price).toEqual(67);
    expect(lease.leaseIdentity().quote.load().duration).toEqual(P_SECONDS_PER_DAY);
    expect(f.vault.vaultMoney().ownerDue).toEqual(ownerProceeds(67));
    protocolFinish(f, lease);
    expect(f.vault.vaultMoney().ownerDue).toEqual(ownerProceeds(67));
}

get fun `test daily pricing bounds the gross product and uint32 duration before accepting terms`() {
    val f = protocolSetup();
    val daily = P_MAX_COINS / P_MAX_RENTAL_DAYS;
    val tiers: DiscountSchedule = {
        count: 1,
        first: { fromDays: P_MAX_RENTAL_DAYS, discountBps: P_MAX_DISCOUNT_BPS },
    };
    expect(
        dailyListing(f, daily as coins, 1, P_MAX_RENTAL_DAYS, tiers),
    ).toHaveSuccessfulTx<SetListing>({
        to: f.vault.address,
    });
    expect(f.vault.quotePrice(P_MAX_RENTAL_DAYS)).toEqual(
        mulDivFloor(daily * P_MAX_RENTAL_DAYS, 1000, 10000),
    );
    val policy = f.vault.listingPolicy().toCell().hash();
    expect(dailyListing(f, (daily + 1) as coins, 1, P_MAX_RENTAL_DAYS, tiers)).toHaveFailedTx({
        to: f.vault.address,
        exitCode: ProtocolErrors.InvalidTerms,
    });
    expect(dailyListing(f, 1, 1, P_MAX_RENTAL_DAYS + 1)).toHaveFailedTx({
        to: f.vault.address,
        exitCode: ProtocolErrors.InvalidTerms,
    });
    expect(f.vault.listingPolicy().toCell().hash()).toEqual(policy);
}

get fun `test daily pricing rejects malformed ranges tiers zero totals and noncanonical slots`() {
    val f = protocolSetup();
    val initial = f.vault.listingPolicy().toCell().hash();
    val runtime = f.vault.vaultRuntime().toCell().hash();
    val money = f.vault.vaultMoney().toCell().hash();
    var index = 0;
    repeat (16) {
        var price: coins = 10000;
        var minDays: uint16 = 2;
        var maxDays: uint16 = 12;
        var tiers = dailyDiscounts();
        if (index == 0) {
            tiers.first.fromDays = 6;
            tiers.second.fromDays = 3;
        }
        if (index == 1) {
            tiers.second.fromDays = 3;
        }
        if (index == 2) {
            tiers.second.discountBps = 500;
        }
        if (index == 3) {
            tiers.second.discountBps = 1000;
        }
        if (index == 4) {
            tiers.third.discountBps = 9001;
        }
        if (index == 5) {
            tiers.first.fromDays = 1;
        }
        if (index == 6) {
            tiers.third.fromDays = 13;
        }
        if (index == 7) {
            minDays = 13;
        }
        if (index == 8) {
            price = 0;
        }
        if (index == 9) {
            minDays = 0;
        }
        if (index == 10) {
            maxDays = P_MAX_RENTAL_DAYS + 1;
        }
        if (index == 11) {
            tiers.count = 4;
        }
        if (index == 12) {
            price = 1;
            tiers = { count: 1, first: { fromDays: 2, discountBps: 9000 } };
        }
        if (index == 13) {
            tiers.count = 0;
        }
        if (index == 14) {
            price = (P_MAX_COINS / 12 + 1) as coins;
        }
        if (index == 15) {
            maxDays = 0;
        }
        expect(dailyListing(f, price, minDays, maxDays, tiers)).toHaveFailedTx<SetListing>({
            to: f.vault.address,
            exitCode: ProtocolErrors.InvalidTerms,
        });
        expect(
            f
                .vault
                .sendUpdateTerms(
                    f.owner,
                    2,
                    0,
                    price,
                    minDays,
                    maxDays,
                    tiers,
                    { value: accountingBudget() },
                ),
        ).toHaveFailedTx<UpdateTerms>({
            to: f.vault.address,
            exitCode: ProtocolErrors.InvalidTerms,
        });
        expect(f.vault.listingPolicy().toCell().hash()).toEqual(initial);
        expect(f.vault.vaultRuntime().toCell().hash()).toEqual(runtime);
        expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
        expect(protocolNftOwner()).toEqual(f.vault.address);
        index += 1;
    }
}

get fun `test daily pricing validates the same terms during factory creation`() {
    val f = protocolSetup(false, false, false);
    var request = f.create.request.load();
    var policy = request.policy.load();
    policy.discounts.count = 4;
    request.policy = policy.toCell();
    expectPaymentRefund(
        f.factory.address,
        f.owner,
        publicCreation(request, PROTOCOL_NOW + 600).toCell(),
        createBudget(protocolFeeConfig()),
    );
    expect(
        f
            .factory
            .vaultRecord(
                vaultId(VaultIdentity {
                    factory: f.factory.address,
                    owner: f.owner,
                    nft: f.nft,
                    nonce: 1,
                }),
            ),
    ).toEqual(null);
    expect(testing.isDeployed(f.vault.address)).toBeFalse();
    expect(protocolNftOwner()).toEqual(f.owner);
}

fun dailyRejectedRent(f: ProtocolFixture, rent: Rent) {
    val runtime = f.vault.vaultRuntime().toCell().hash();
    val money = f.vault.vaultMoney().toCell().hash();
    val policy = f.vault.listingPolicy().toCell().hash();
    val balance = testing.getAccountBalance(f.vault.address);
    val value = rent.request.load().quote.load().price + grams("0.2");
    val trace = expectPaymentRefund(f.vault.address, f.alice.address, rent.toCell(), value);
    expect(trace).toHaveTx({
        from: f.vault.address,
        to: f.alice.address,
        value: value - actorFees(trace, f.vault.address),
    });
    expect(testing.getAccountBalance(f.vault.address)).toEqual(balance);
    expect(f.vault.vaultRuntime().toCell().hash()).toEqual(runtime);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    expect(f.vault.listingPolicy().toCell().hash()).toEqual(policy);
    expect(protocolNftOwner()).toEqual(f.vault.address);
}

get fun `test daily pricing rejects wrong days totals and stale revisions with exact excess refunds`() {
    val f = protocolSetup();
    expect(dailyListing(f, 10000, 2, 12, dailyDiscounts())).toHaveSuccessfulTx<SetListing>({
        to: f.vault.address,
    });
    val rent = protocolRent(f, 1100002, 7);
    var index = 0;
    repeat (5) {
        var invalid = rent;
        var request = invalid.request.load();
        var quote = request.quote.load();
        if (index == 0) {
            quote.duration = P_SECONDS_PER_DAY;
        }
        if (index == 1) {
            quote.duration = 13 * P_SECONDS_PER_DAY;
        }
        if (index == 2) {
            quote.price -= 1;
        }
        if (index == 3) {
            quote.price += 1;
        }
        if (index == 4) {
            quote.duration += 1;
        }
        request.quote = quote.toCell();
        invalid.request = request.toCell();
        dailyRejectedRent(f, invalid);
        index += 1;
    }
    expect(dailyListing(f, 10001, 2, 12, dailyDiscounts())).toHaveSuccessfulTx<SetListing>({
        to: f.vault.address,
    });
    dailyRejectedRent(f, rent);
    var stalePrice = rent;
    var request = stalePrice.request.load();
    request.revision = f.vault.listingPolicy().revision;
    stalePrice.request = request.toCell();
    dailyRejectedRent(f, stalePrice);
    val current = protocolRent(f, 1100002, 7);
    expect(
        f
            .vault
            .sendAny(
                f.alice.address,
                current.toCell(),
                { value: f.vault.minimumValue(0x52560005, 7) },
            ),
    ).toHaveSuccessfulTx<LeaseReport>({ to: f.vault.address });
    expect(f.vault.vaultMoney().ownerDue).toEqual(ownerProceeds(52505));
}

fun dailyPricingCycle(multiplier: uint32) {
    val original = testing.getConfig();
    var config = original;
    var gas = config.getGasPrices(BASECHAIN);
    gas.other.gasPrice *= multiplier;
    config.setGasPrices(gas, BASECHAIN);
    expect(testing.setConfig(config)).toBeTrue();
    val f = protocolSetup();
    expect(
        dailyListing(f, PROTOCOL_PRICE, 1, 12, dailyDiscounts()),
    ).toHaveSuccessfulTx<SetListing>({
        to: f.vault.address,
    });
    val rent = protocolRent(f, 1100003, 7);
    expect(f.vault.quotePrice(7)).toEqual(grams("5.25"));
    expect(
        f
            .vault
            .sendAny(
                f.alice.address,
                rent.toCell(),
                { value: f.vault.minimumValue(0x52560005, 7) },
            ),
    ).toHaveSuccessfulTx<LeaseReport>({ to: f.vault.address });
    val lease = predictedProtocolLease(f, rent, f.alice.address);
    expect(lease.leaseIdentity().quote.load().price).toEqual(grams("5.25"));
    expect(lease.leaseState().expiresAt - lease.leaseState().startedAt).toEqual(
        7 * P_SECONDS_PER_DAY,
    );
    expect(f.vault.vaultMoney().ownerDue).toEqual(ownerProceeds(grams("5.25")));
    protocolFinish(f, lease);
    val aborted = adversarialAbort(f, f.bob.address, 1100004, false, 10);
    expect(protocolLeaseReceipt(f, aborted).identity.load().quote.load().price).toEqual(grams("6"));
    expect(f.vault.vaultMoney().ownerDue).toEqual(ownerProceeds(grams("5.25")));
    expect(f.vault.vaultMoney().refunds.get(f.bob.address).loadValue()).toEqual(grams("6"));
    expect(f.vault.vaultMoney().totalRefunds).toEqual(grams("6"));
    expect(f.vault.sendWithdrawProfit(f.alice.address, 2, { value: accountingBudget() })).toHaveTx({
        from: f.vault.address,
        to: f.owner,
        value: ownerProceeds(grams("5.25")),
    });
    expect(
        f
            .vault
            .sendClaimRefund(
                f.alice.address,
                3,
                f.bob.address,
                { value: accountingBudget() },
            ),
    ).toHaveTx({
        from: f.vault.address,
        to: f.bob.address,
        value: grams("6"),
    });
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    expect(f.vault.vaultMoney().lockedRent).toEqual(0);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
    expect(f.vault.vaultMoney().refunds.get(f.bob.address).isFound).toBeFalse();
    expectVaultSolvent(f);
    expect(testing.setConfig(original)).toBeTrue();
}

get fun `test daily pricing full rental and abort account the computed total to the correct creditor`() {
    dailyPricingCycle(1);
}

get fun `test daily pricing three tiers remain funded at exact budgets with fivefold gas prices`() {
    dailyPricingCycle(5);
}

get fun `test daily pricing recovery proof cannot activate a vault with invalid initial terms`() {
    val f = protocolSetup();
    val proof = independentRecoveryFactoryProof(f);
    var boot = f.factory.vaultRecord(vaultId(f.vault.vaultIdentity()))!.boot.load();
    var policy = boot.policy.load();
    policy.discounts.count = 4;
    boot.policy = policy.toCell();
    val clone = RentalVault.fromStorage(boot);
    prepareProtocolAccount(clone.address);
    clone.deploy(f.bob.address, { value: TEST_PAY });
    expect(
        clone.sendRecoverVaultFromProof(f.owner, 1, proof, { value: accountingBudget() }),
    ).toHaveFailedTx({
        to: clone.address,
        exitCode: ProtocolErrors.InvalidTerms,
    });
    expect(clone.vaultRuntime().factoryConfirmed).toBeFalse();
    expect(clone.listingPolicy().revision).toEqual(0);
    expect(clone.vaultMoney().ownerDue + clone.vaultMoney().totalRefunds).toEqual(0);
    expect(protocolNftOwner()).toEqual(f.vault.address);
}

fun payoutCoverageCredits(): ProtocolFixture {
    val f = protocolSetup();
    adversarialAbort(f, f.alice.address, 1200001);
    val lease = protocolStart(f, f.bob.address, 1200002);
    protocolFinish(f, lease);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(f.vault.vaultMoney().refunds.get(f.alice.address).loadValue()).toEqual(PROTOCOL_PRICE);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
    expect(
        f.vault.sendClaimVaultSurplus(f.owner, 77, { value: accountingBudget() }),
    ).toHaveSuccessfulTx({ to: f.vault.address });
    expect(testing.getAccountBalance(f.vault.address)).toEqual(
        PROTOCOL_PRICE + PROTOCOL_OWNER_PRICE + P_RESERVE,
    );
    return f;
}

fun payoutCoverageLate(ownerFirst: bool) {
    val f = payoutCoverageCredits();
    val initial = testing.getAccountBalance(f.vault.address);
    val before = f.vault.vaultMoney().toCell().hash();
    val elapsed = 50 * 365 * 86400;
    val storage = testing.getAccountStorageFee(f.vault.address, elapsed)!;
    testing.setNow(blockchain.now() + elapsed);
    val budget = accountingBudget();
    expect(budget).toEqual(grams("0.01"));
    val callerBefore = testing.getAccountBalance(f.bob.address);
    val ownerBefore = testing.getAccountBalance(f.owner);
    val renterBefore = testing.getAccountBalance(f.alice.address);
    val failed = ownerFirst
        ? f.vault.sendWithdrawProfit(f.bob.address, 1, { value: budget, bounce: true })
        : f
            .vault
            .sendClaimRefund(f.bob.address, 1, f.alice.address, { value: budget, bounce: true });
    expect(failed).toHaveFailedTx({ to: f
            .vault
            .address, exitCode: ProtocolErrors.InsufficientCoverage });
    val description = failed.at(0).tx.load().description.load();
    assert (description is TlbTransOrd) throw 999;
    expect(description.storagePh.unwrap().storageFeesCollected).toEqual(storage);
    val compute = description.computePh;
    assert (compute is TlbTrComputeVm) throw 999;
    expect(compute.data.load().exitCode).toEqual(ProtocolErrors.InsufficientCoverage as int);
    expect(description.action is TlbNone).toBeTrue();
    expect(failed.at(0).allOutActions().size()).toEqual(0);
    expect(failed.at(0).outMessages.size()).toEqual(1);
    val fees = calculateGasFee(BASECHAIN, failed.at(0).tx.load().getUsedGas()) +
        calculateForwardFee(BASECHAIN, 0, 0);
    expect(actorFees(failed, f.vault.address)).toEqual(storage + fees);
    val returned = budget - fees;
    val bounce = TlbCommonMessageInfo.fromSlice(
        failed.at(0).outMessages.get(0).beginParse(),
        { assertEndAfterReading: false },
    );
    assert (bounce is TlbInternalMessage) throw 999;
    expect(bounce.bounced).toBeTrue();
    expect(bounce.bounce).toBeFalse();
    expect(bounce.src).toEqual(f.vault.address);
    expect(bounce.dest).toEqual(f.bob.address);
    expect(bounce.value.grams).toEqual(returned);
    expect(failed).toHaveTx({ from: f.vault.address, to: f.bob.address, value: returned });
    expect(testing.getAccountBalance(f.bob.address)).toEqual(
        callerBefore + returned - actorFees(failed, f.bob.address),
    );
    expect(testing.getAccountBalance(f.owner)).toEqual(ownerBefore);
    expect(testing.getAccountBalance(f.alice.address)).toEqual(renterBefore);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(before);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(f.vault.vaultMoney().lockedRent).toEqual(0);
    expect(f.vault.vaultMoney().refunds.get(f.alice.address).loadValue()).toEqual(PROTOCOL_PRICE);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
    expect(testing.getAccountBalance(f.vault.address)).toEqual(
        initial - storage,
    );
    println(
        "PAYOUT_REJECT owner={} storage={} gas={} callerBounce={}",
        ownerFirst,
        storage,
        failed.at(0).tx.load().getUsedGas(),
        returned,
    );
    println(
        "PAYOUT_REJECT_FEES owner={} callerFees={} vaultBalance={}",
        ownerFirst,
        fees,
        testing.getAccountBalance(f.vault.address),
    );
    val deficit = initial - testing.getAccountBalance(f.vault.address);
    expect(deficit).toEqual(storage);
    val shortValue = deficit + budget - 1;
    val shortCallerBefore = testing.getAccountBalance(f.bob.address);
    val short = ownerFirst
        ? f.vault.sendWithdrawProfit(f.bob.address, 2, { value: shortValue, bounce: true })
        : f
            .vault
            .sendClaimRefund(
                f.bob.address,
                2,
                f.alice.address,
                { value: shortValue, bounce: true },
            );
    expect(short).toHaveFailedTx({ to: f
            .vault
            .address, exitCode: ProtocolErrors.InsufficientCoverage });
    expect(short.at(0).allOutActions().size()).toEqual(0);
    expect(short.at(0).outMessages.size()).toEqual(1);
    val shortFees = calculateGasFee(BASECHAIN, short.at(0).tx.load().getUsedGas()) +
        calculateForwardFee(BASECHAIN, 0, 0);
    expect(actorFees(short, f.vault.address)).toEqual(shortFees);
    expect(short).toHaveTx({ from: f.vault.address, to: f.bob.address, value: shortValue -
            shortFees });
    expect(testing.getAccountBalance(f.bob.address)).toEqual(
        shortCallerBefore + shortValue - shortFees - actorFees(short, f.bob.address),
    );
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(before);
    expect(testing.getAccountBalance(f.vault.address)).toEqual(initial - storage);
    expect(testing.getAccountBalance(f.owner)).toEqual(ownerBefore);
    expect(testing.getAccountBalance(f.alice.address)).toEqual(renterBefore);
    val firstAmount = ownerFirst ? PROTOCOL_OWNER_PRICE : PROTOCOL_PRICE;
    val secondAmount = ownerFirst ? PROTOCOL_PRICE : PROTOCOL_OWNER_PRICE;
    val paid = ownerFirst
        ? f.vault.sendWithdrawProfit(f.bob.address, 3, { value: deficit + budget, bounce: true })
        : f
            .vault
            .sendClaimRefund(
                f.bob.address,
                3,
                f.alice.address,
                { value: deficit + budget, bounce: true },
            );
    expect(paid).toHaveSuccessfulTx({ to: f.vault.address });
    expect(paid).toHaveTx({
        from: f.vault.address,
        to: ownerFirst ? f.owner : f.alice.address,
        value: firstAmount,
    });
    expect(testing.getAccountBalance(ownerFirst ? f.owner : f.alice.address)).toEqual(
        (ownerFirst ? ownerBefore : renterBefore) + firstAmount -
            actorFees(paid, ownerFirst ? f.owner : f.alice.address),
    );
    expect(testing.getAccountBalance(f.vault.address)).toEqual(initial - firstAmount);
    expect(
        ownerFirst ? f.vault.vaultMoney().ownerDue : f.vault.vaultMoney().totalRefunds,
    ).toEqual(0);
    expect(ownerFirst ? f.vault.vaultMoney().totalRefunds : f.vault.vaultMoney().ownerDue).toEqual(
        secondAmount,
    );
    val paidRemainder = budget - actorFees(paid, f.vault.address);
    expect(paid).toHaveTx({ from: f.vault.address, to: f.bob.address, value: paidRemainder });
    val last = ownerFirst
        ? f
            .vault
            .sendClaimRefund(f.bob.address, 4, f.alice.address, { value: budget, bounce: true })
        : f.vault.sendWithdrawProfit(f.bob.address, 4, { value: budget, bounce: true });
    expect(last).toHaveSuccessfulTx({ to: f.vault.address });
    expect(last).toHaveTx({
        from: f.vault.address,
        to: ownerFirst ? f.alice.address : f.owner,
        value: secondAmount,
    });
    expect(testing.getAccountBalance(f.vault.address)).toEqual(P_RESERVE);
    expect(
        f.vault.vaultMoney().ownerDue + f.vault.vaultMoney().totalRefunds +
            f.vault.vaultMoney().lockedRent,
    ).toEqual(0);
    expect(f.vault.vaultMoney().refunds.isEmpty()).toBeTrue();
    expect(protocolNftOwner()).toEqual(f.vault.address);
    println(
        "PAYOUT_RETRY owner={} attached={} fees={} callerRemainder={} finalBalance={}",
        ownerFirst,
        deficit + budget,
        actorFees(paid, f.vault.address),
        paidRemainder,
        testing.getAccountBalance(f.vault.address),
    );
}

get fun `test payout coverage WithdrawProfit after fifty years refunds an underfunded caller`() {
    payoutCoverageLate(true);
}

get fun `test payout coverage ClaimRefund after fifty years refunds an underfunded caller`() {
    payoutCoverageLate(false);
}

get fun `test payout coverage funded WithdrawProfit after a cycle keeps exact balances`() {
    val f = payoutCoverageCredits();
    val budget = accountingBudget();
    val ownerBefore = testing.getAccountBalance(f.owner);
    val callerBefore = testing.getAccountBalance(f.bob.address);
    val paid = f.vault.sendWithdrawProfit(f.bob.address, 1, { value: budget, bounce: true });
    expect(paid).toHaveSuccessfulTx<WithdrawProfit>({ to: f.vault.address });
    expect(paid.at(0).outMessages.size()).toEqual(2);
    expect(paid).toHaveTx({ from: f.vault.address, to: f.owner, value: PROTOCOL_OWNER_PRICE });
    expect(testing.getAccountBalance(f.owner) - ownerBefore + actorFees(paid, f.owner)).toEqual(
        PROTOCOL_OWNER_PRICE,
    );
    val remainder = budget - actorFees(paid, f.vault.address);
    expect(paid).toHaveTx({ from: f.vault.address, to: f.bob.address, value: remainder });
    expect(testing.getAccountBalance(f.bob.address)).toEqual(
        callerBefore + remainder - actorFees(paid, f.bob.address),
    );
    expect(testing.getAccountBalance(f.vault.address)).toEqual(
        PROTOCOL_PRICE + P_RESERVE,
    );
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
    expect(f.vault.vaultMoney().refunds.get(f.alice.address).loadValue()).toEqual(PROTOCOL_PRICE);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    println(
        "PAYOUT_FUNDED gas={} fees={} callerRemainder={}",
        paid.at(0).tx.load().getUsedGas(),
        actorFees(paid, f.vault.address),
        remainder,
    );
}

fun expectPaymentComment(body: slice, text: slice) {
    var tail = body;
    expect(tail.loadUint(32)).toEqual(0);
    expect(tail.remainingRefsCount()).toEqual(0);
    expect(tail.bitsEqual(text)).toBeTrue();
    expect(PaymentComment.fromSlice(body).text.bitsEqual(text)).toBeTrue();
    val (cells, _, _) = body.toCell().calculateSizeStrict(8192);
    expect(cells).toEqual(1);
}

fun expectCommentTransfers(
    trace: SendResultList,
    sender: address,
    recipient: address,
    text: slice,
    count: int = 1,
) {
    var found = 0;
    var i = 0;
    repeat (trace.size()) {
        val message = trace.at(i).tx.load().loadInMsg<RemainingBitsAndRefs>();
        val info = message.info;
        if (info is TlbInternalMessage && info.src == sender && info.dest == recipient) {
            expect(info.bounce).toBeFalse();
            expect(info.bounced).toBeFalse();
            expectPaymentComment(message.loadBody(), text);
            found += 1;
        }
        i += 1;
    }
    expect(found).toEqual(count);
}

fun expectCommentAction(step: SendResult, recipient: address, text: slice, mode: int) {
    val actions = step.allOutActions();
    var found = 0;
    var i = 0;
    repeat (actions.size()) {
        val action = actions.at(i);
        if (action is TlbOutActionSendMessage) {
            val message = action.loadMessage<RemainingBitsAndRefs>();
            val info = message.info;
            if (info is TlbIntMsgInfoRelaxed && info.dest == recipient) {
                expect(action.mode).toEqual(mode);
                expectPaymentComment(message.loadBody(), text);
                found += 1;
            }
        }
        i += 1;
    }
    expect(found).toEqual(1);
}

fun expectProtocolBody<T>(trace: SendResultList, sender: address, recipient: address, body: T) {
    val expected = body.toCell();
    val opcode = expected.beginParse().preloadUint(32);
    val transaction = trace.findTransaction({ from: sender, to: recipient, opcode })!;
    val actual = transaction.loadInMsg<RemainingBitsAndRefs>().loadBody();
    expect(actual.toCell().hash()).toEqual(expected.hash());
}

fun measurePaymentTrace(trace: SendResultList, label: string) {
    val root = trace.at(0).tx.load();
    println(
        "COMMENT_TRACE label={} gas={} fees={}",
        label,
        root.getUsedGas(),
        actorFees(trace, root.getAccountAddress()),
    );
    var i = 0;
    repeat (trace.at(0).outMessages.size()) {
        val message = trace.at(0).outMessages.get(i);
        val (cells, bits, _) = message.calculateSizeStrict(8192);
        val incoming = TlbMessage<RemainingBitsAndRefs, TlbInternalMessage>.fromCell(message);
        val body = incoming.loadBody();
        println(
            "COMMENT_OUT label={} index={} bits={} cells={} bodyBits={}",
            label,
            i,
            bits,
            cells,
            body.remainingBitsCount(),
        );
        println(
            "COMMENT_VALUE label={} index={} value={} forward={}",
            label,
            i,
            incoming.info.value.grams,
            incoming.info.forwardFee,
        );
        i += 1;
    }
}

get fun `test payment comments encoding and idle footprint costs`() {
    val f = payoutCoverageCredits();
    val entries = testing.getConfig().getStoragePrices();
    var entry = entries.findFirst();
    while (entry.isFound) {
        val prices = entry.loadValue();
        if (prices.initialUnixTime <= blockchain.now()) {
            println(
                "COMMENT_STORAGE_PRICE since={} bit={} cell={}",
                prices.initialUnixTime,
                prices.bitPrice,
                prices.cellPrice,
            );
        }
        entry = entries.iterateNext(entry);
    }
    val forwarding = testing.getConfig().getMsgForwardPrices(BASECHAIN);
    println(
        "COMMENT_FORWARD_PRICE lump={} bit={} cell={}",
        forwarding.lumpPrice,
        forwarding.bitPrice,
        forwarding.cellPrice,
    );
    val names: array<string> = ["RentalVault", "RentalLease", "RentalFactory"];
    var index = 0;
    repeat (names.size()) {
        val name = names.get(index);
        val (cells, bits, _) = build(name).calculateSizeStrict(8192);
        println("COMMENT_CODE name={} bits={} cells={}", name, bits, cells);
        index += 1;
    }
    val account = testing.getAccountState(f.vault.address)!;
    println(
        "COMMENT_VAULT bits={} cells={} yearFee={}",
        account.storageStat.used.bits,
        account.storageStat.used.cells,
        testing.getAccountStorageFee(f.vault.address, 365 * 86400)!,
    );
    val texts: array<slice> = [
        "Rent profit".literalSlice(),
        "Rent refund".literalSlice(),
        "Rent change".literalSlice(),
        "Rent payment rejected".literalSlice(),
        "Rent closed".literalSlice(),
        "Protocol fees".literalSlice(),
    ];
    val empty = createMessage({
        dest: f.bob.address,
        value: PROTOCOL_PRICE,
        bounce: BounceMode.NoBounce,
    });
    index = 0;
    repeat (texts.size()) {
        val text = texts.get(index);
        val commentTransfer = createMessage({
            dest: f.bob.address,
            value: PROTOCOL_PRICE,
            bounce: BounceMode.NoBounce,
            body: UnsafeBodyNoRef { forceInline: PaymentComment { text } },
        });
        val (cells, bits, _) = commentTransfer.messageCell.calculateSizeStrict(8192);
        val (emptyCells, emptyBits, _) = empty.messageCell.calculateSizeStrict(8192);
        expect(cells).toEqual(emptyCells);
        expect(bits - emptyBits).toEqual(32 + text.remainingBitsCount());
        val extra = commentTransfer.estimateFeeWithoutSending(SEND_MODE_PAY_FEES_SEPARATELY) -
            empty.estimateFeeWithoutSending(SEND_MODE_PAY_FEES_SEPARATELY);
        expect(extra).toEqual(0);
        println(
            "COMMENT_ENCODING index={} extraBits={} extraCells={} extraForward={}",
            index,
            bits - emptyBits,
            cells - emptyCells,
            extra,
        );
        index += 1;
    }
    val owner = f.vault.sendWithdrawProfit(f.bob.address, 1, { value: accountingBudget() });
    expect(owner).toHaveTx({ from: f.vault.address, to: f.owner, value: PROTOCOL_OWNER_PRICE });
    measurePaymentTrace(owner, "profit");
    expectCommentTransfers(owner, f.vault.address, f.owner, "Rent profit".literalSlice());
    expectCommentTransfers(owner, f.vault.address, f.bob.address, "Rent change".literalSlice());
    expectCommentAction(owner.at(0), f.owner, "Rent profit".literalSlice(), 17);
    expectCommentAction(owner.at(0), f.bob.address, "Rent change".literalSlice(), 130);
    expect(testing.getAccountBalance(f.vault.address)).toEqual(
        PROTOCOL_PRICE + P_RESERVE,
    );
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(PROTOCOL_PRICE);
    val refund = f
        .vault
        .sendClaimRefund(
            f.bob.address,
            2,
            f.alice.address,
            { value: accountingBudget() },
        );
    expect(refund).toHaveTx({ from: f.vault.address, to: f.alice.address, value: PROTOCOL_PRICE });
    measurePaymentTrace(refund, "refund");
    expectCommentTransfers(refund, f.vault.address, f.alice.address, "Rent refund".literalSlice());
    expectCommentTransfers(refund, f.vault.address, f.bob.address, "Rent change".literalSlice());
    expectCommentAction(refund.at(0), f.alice.address, "Rent refund".literalSlice(), 17);
    expectCommentAction(refund.at(0), f.bob.address, "Rent change".literalSlice(), 130);
    expect(testing.getAccountBalance(f.vault.address)).toEqual(P_RESERVE);
    expect(f.vault.vaultMoney().totalRefunds).toEqual(0);
    expect(f.vault.vaultMoney().refunds.isEmpty()).toBeTrue();
    var invalid = protocolRent(f, 1300003);
    var request = invalid.request.load();
    request.revision += 1;
    invalid.request = request.toCell();
    val rejectedValue = PROTOCOL_PRICE + rentBudget(build("RentalLease"));
    val rejected = f
        .vault
        .sendAny(
            f.alice.address,
            invalid.toCell(),
            { value: rejectedValue, bounce: false },
        );
    expect(rejected).toHaveSuccessfulTx({ to: f.vault.address });
    measurePaymentTrace(rejected, "rejected_rent");
    expectCommentTransfers(
        rejected,
        f.vault.address,
        f.alice.address,
        "Rent payment rejected".literalSlice(),
    );
    expectCommentAction(
        rejected.at(0),
        f.alice.address,
        "Rent payment rejected".literalSlice(),
        80,
    );
    expect(rejected).toHaveTx({
        from: f.vault.address,
        to: f.alice.address,
        value: rejectedValue - actorFees(rejected, f.vault.address),
    });
    var invalidCreate = f.create;
    var creation = invalidCreate.request.load();
    creation.networkId += 1;
    invalidCreate.request = creation.toCell();
    val creationValue = createBudget(protocolFeeConfig());
    val factoryBefore = testing.getAccountBalance(f.factory.address);
    val rejectedCreation = f
        .factory
        .sendAny(
            f.owner,
            invalidCreate.toCell(),
            { value: creationValue, bounce: false },
        );
    expect(rejectedCreation).toHaveSuccessfulTx({ to: f.factory.address });
    measurePaymentTrace(rejectedCreation, "rejected_creation");
    expectCommentTransfers(
        rejectedCreation,
        f.factory.address,
        f.owner,
        "Rent payment rejected".literalSlice(),
    );
    expectCommentAction(
        rejectedCreation.at(0),
        f.owner,
        "Rent payment rejected".literalSlice(),
        80,
    );
    val description = rejectedCreation.at(0).tx.load().description.load();
    assert (description is TlbTransOrd) throw 999;
    val storageFee = description.storagePh.unwrap().storageFeesCollected;
    expect(rejectedCreation).toHaveTx({
        from: f.factory.address,
        to: f.owner,
        value: creationValue - actorFees(rejectedCreation, f.factory.address) + storageFee,
    });
    expect(testing.getAccountBalance(f.factory.address)).toEqual(factoryBefore - storageFee);
    expect(testing.getAccountBalance(f.vault.address)).toEqual(P_RESERVE);
    expect(protocolNftOwner()).toEqual(f.vault.address);
}

get fun `test payment comments factory creation preserves protocol bodies`() {
    val f = protocolSetup(false, false, false);
    val trace = f
        .factory
        .sendAny(
            f.owner,
            f.create.toCell(),
            { value: createBudget(protocolFeeConfig()), bounce: false },
        );
    expect(trace).toHaveSuccessfulDeploy({ to: f.vault.address });
    expect(trace).toHaveSuccessfulTx<VaultReady>({ to: f.factory.address });
    measurePaymentTrace(trace, "creation");
    expectCommentTransfers(trace, f.factory.address, f.owner, "Rent change".literalSlice(), 2);
    expectCommentTransfers(trace, f.vault.address, f.owner, "Rent change".literalSlice());
    expectCommentAction(trace.at(0), f.owner, "Rent change".literalSlice(), 130);
    val boot = f.factory.vaultRecord(vaultId(f.vault.vaultIdentity()))!.boot;
    expectProtocolBody(
        trace,
        f.factory.address,
        f.vault.address,
        EnsureVault {
            queryId: f.create.queryId,
            identityHash: boot.hash(),
            recovery: false,
        },
    );
    expectProtocolBody(
        trace,
        f.vault.address,
        f.factory.address,
        VaultReady {
            queryId: f.create.queryId,
            vaultId: vaultId(f.vault.vaultIdentity()),
            identityHash: boot.hash(),
        },
    );
    val retry = f
        .factory
        .sendRetryCreateVault(
            f.bob.address,
            2,
            vaultId(f.vault.vaultIdentity()),
            { value: createBudget(protocolFeeConfig()) },
        );
    val prepare = retry
        .findTransaction({ from: f.factory.address, to: f.vault.address })!
        .loadInMsg<RemainingBitsAndRefs>();
    expect(prepare.loadBody().isEmpty()).toBeTrue();
    val prepareInfo = prepare.info;
    assert (prepareInfo is TlbInternalMessage) throw 999;
    expect(prepareInfo.value.grams).toEqual(messageValue());
    expect(prepareInfo.bounce).toBeFalse();
    expectProtocolBody(
        retry,
        f.factory.address,
        f.vault.address,
        EnsureVault {
            queryId: 2,
            identityHash: boot.hash(),
            recovery: true,
        },
    );
    expectProtocolBody(
        retry,
        f.vault.address,
        f.factory.address,
        VaultReady {
            queryId: 2,
            vaultId: vaultId(f.vault.vaultIdentity()),
            identityHash: boot.hash(),
        },
    );
    expect(protocolNftOwner()).toEqual(f.owner);
}

get fun `test payment comments lease close and recovery preserve protocol bodies`() {
    val f = protocolSetup(false);
    val operation = f.vault.vaultRuntime().operation;
    val rent = protocolRent(f, 1300010);
    val started = f
        .vault
        .sendAny(
            f.alice.address,
            rent.toCell(),
            { value: PROTOCOL_PRICE + rentBudget(build("RentalLease")) },
        );
    val lease = predictedProtocolLease(f, rent, f.alice.address);
    val identity = lease.leaseIdentity();
    val state = lease.leaseState();
    val hash = identity.toCell().hash();
    expect(protocolNftOwner()).toEqual(lease.address);
    expectProtocolBody(
        started,
        f.vault.address,
        lease.address,
        EnsureLease {
            sequence: identity.sequence,
            identityHash: hash,
            startDeadline: identity.startDeadline,
        },
    );
    expectProtocolBody(
        started,
        lease.address,
        f.vault.address,
        LeaseReady {
            sequence: identity.sequence,
            identityHash: hash,
        },
    );
    expectProtocolBody(
        started,
        f.vault.address,
        f.nft,
        NftTransfer {
            queryId: (4 << 56) | (operation + 1),
            newOwner: lease.address,
            responseDestination: f.vault.address,
            customPayload: null,
            forwardAmount: nftForwardValue(),
            forwardPayload: RefNftPayload {
                value: HandoffContext {
                    sequence: identity.sequence,
                    identityHash: hash,
                }.toCell(),
            },
        },
    );
    expectProtocolBody(
        started,
        lease.address,
        f.nft,
        NftTransfer {
            queryId: (1 << 56) | state.operation,
            newOwner: lease.address,
            responseDestination: lease.address,
            customPayload: null,
            forwardAmount: 0,
            forwardPayload: InlineNftPayload { value: createEmptySlice() },
        },
    );
    expectProtocolBody(
        started,
        lease.address,
        f.vault.address,
        LeaseReport {
            sequence: identity.sequence,
            identityHash: hash,
            decision: LeaseDecision.Activated,
            startedAt: state.startedAt,
            expiresAt: state.expiresAt,
            terminal: false,
        },
    );
    expectProtocolBody(
        started,
        f.vault.address,
        lease.address,
        ReportAccepted {
            sequence: identity.sequence,
            identityHash: hash,
        },
    );
    testing.setNow(state.expiresAt);
    val finished = lease.sendFinishLease(f.bob.address, 1, { value: finishBudget() });
    measurePaymentTrace(finished, "finish");
    var totalGas = 0;
    var i = 0;
    repeat (finished.size()) {
        val step = finished.at(i);
        if (step.tx.load().getAccountAddress() == lease.address) {
            totalGas += step.tx.load().getUsedGas();
            var j = 0;
            repeat (step.outMessages.size()) {
                val msg = TlbMessage<RemainingBitsAndRefs, TlbInternalMessage>.fromCell(
                    step.outMessages.get(j),
                );
                if (msg.info.dest == f.alice.address) {
                    expectCommentAction(step, f.alice.address, "Rent closed".literalSlice(), 162);
                    println(
                        "COMMENT_CLOSE gas={} rootFees={} renterValue={}",
                        step.tx.load().getUsedGas(),
                        step.tx.load().totalFees.grams,
                        msg.info.value.grams,
                    );
                }
                j += 1;
            }
        }
        i += 1;
    }
    println("COMMENT_LEASE_TOTAL gas={} budget={}", totalGas, finishBudget());
    expectCommentTransfers(finished, lease.address, f.alice.address, "Rent closed".literalSlice());
    expectCommentTransfers(finished, lease.address, f.bob.address, "Rent change".literalSlice());
    expectProtocolBody(
        finished,
        lease.address,
        f.nft,
        NftTransfer {
            queryId: (2 << 56) | max(state.operation + 1, finished.at(0).lt),
            newOwner: f.vault.address,
            responseDestination: lease.address,
            customPayload: null,
            forwardAmount: nftForwardValue(),
            forwardPayload: RefNftPayload {
                value: LeaseReturnContext {
                    sequence: identity.sequence,
                    identityHash: hash,
                }.toCell(),
            },
        },
    );
    expectProtocolBody(
        finished,
        lease.address,
        f.vault.address,
        LeaseReport {
            sequence: identity.sequence,
            identityHash: hash,
            decision: LeaseDecision.Activated,
            startedAt: state.startedAt,
            expiresAt: state.expiresAt,
            terminal: true,
        },
    );
    expectProtocolBody(
        finished,
        f.vault.address,
        lease.address,
        ReturnConfirmed {
            sequence: identity.sequence,
            identityHash: hash,
        },
    );
    expectProtocolLeaseDeleted(lease);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    val cycle = f.vault.cycleReceipt(identity.sequence)!;
    val restored = f
        .vault
        .sendRecoverLease(
            f.bob.address,
            2,
            identity.sequence,
            { value: restoreBudget(build("RentalLease")) },
        );
    val prepare = restored
        .findTransaction({ from: f.vault.address, to: lease.address })!
        .loadInMsg<RemainingBitsAndRefs>();
    expect(prepare.loadBody().isEmpty()).toBeTrue();
    val prepareInfo = prepare.info;
    assert (prepareInfo is TlbInternalMessage) throw 999;
    expect(prepareInfo.value.grams).toEqual(messageValue());
    expect(prepareInfo.bounce).toBeFalse();
    expectProtocolBody(
        restored,
        f.vault.address,
        lease.address,
        RestoreLease {
            sequence: identity.sequence,
            identityHash: hash,
            startDeadline: cycle.startDeadline,
            decision: cycle.decision,
            startedAt: cycle.startedAt,
            expiresAt: cycle.expiresAt,
            terminal: cycle.terminal,
        },
    );
    expectCommentTransfers(restored, lease.address, f.alice.address, "Rent closed".literalSlice());
    expectProtocolLeaseDeleted(lease);
    expect(protocolNftOwner()).toEqual(f.vault.address);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
}

get fun `test protocol fees are sent at activation once on the discounted total`() {
    val f = protocolSetup();
    dailyListing(f, PROTOCOL_PRICE, 1, 12, dailyDiscounts());
    val rent = protocolRent(f, 1500001, 7);
    val before = testing.getAccountBalance(f.fees.address);
    val trace = f
        .vault
        .sendAny(f.alice.address, rent.toCell(), { value: f.vault.minimumValue(0x52560005, 7) });
    val lease = predictedProtocolLease(f, rent, f.alice.address);
    expect(protocolNftOwner()).toEqual(lease.address);
    expect(lease.leaseIdentity().quote.load().price).toEqual(grams("5.25"));
    expect(f.vault.vaultMoney().ownerDue).toEqual(grams("5.145"));
    expect(trace).toHaveTx({ from: f.feeRelay.address, to: f.fees.address, value: grams("0.105") });
    expectCommentTransfers(
        trace,
        f.feeRelay.address,
        f.fees.address,
        "Protocol fees".literalSlice(),
        1,
    );
    expect(
        testing.getAccountBalance(f.fees.address) - before +
            actorFees(trace, f.fees.address, false),
    ).toEqual(grams("0.105"));
    val info = f.vault.protocolFeeInfo();
    expect(info.relay).toEqual(f.feeRelay.address);
    expect(info.rateBps).toEqual(200);
    val money = f.vault.vaultMoney().toCell().hash();
    val paid = testing.getAccountBalance(f.fees.address);
    val repeated = lease.sendReconcileLease(
        f.bob.address,
        1,
        { value: lease.minimumValue(0x524c0007) },
    );
    expect(repeated).toHaveSuccessfulTx<LeaseReport>({ to: f.vault.address });
    expect(
        repeated.findTransaction({ from: f.vault.address, to: f.feeRelay.address }),
    ).toEqual(null);
    val returned = protocolFinish(f, lease);
    expect(
        returned.findTransaction({ from: f.vault.address, to: f.feeRelay.address }),
    ).toEqual(null);
    expect(testing.getAccountBalance(f.fees.address)).toEqual(paid);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
}

get fun `test protocol fees round down without overflow or changing the renter quote`() {
    val prices: array<coins> = [
        1,
        49,
        50,
        51,
        99,
        100,
        P_MAX_COINS as coins,
    ];
    var index = 0;
    repeat (prices.size()) {
        val price = prices.get(index);
        expect(protocolFee(price)).toEqual(price / 50);
        expect(ownerProceeds(price) + protocolFee(price)).toEqual(price);
        index += 1;
    }
    val f = protocolSetup();
    dailyListing(f, 67, 1, 1, {});
    val lease = protocolStart(f, f.alice.address, 1500002);
    expect(lease.leaseIdentity().quote.load().price).toEqual(67);
    expect(f.vault.vaultMoney().ownerDue).toEqual(66);
}

get fun `test protocol fees below one nanoton do not emit a zero payment`() {
    val f = protocolSetup();
    dailyListing(f, 49, 1, 1, {});
    val before = testing.getAccountBalance(f.fees.address);
    protocolStart(f, f.alice.address, 1500003);
    expect(f.vault.vaultMoney().ownerDue).toEqual(49);
    expect(testing.getAccountBalance(f.fees.address)).toEqual(before);
}

fun automaticProtocolFees(multiplier: uint32) {
    val f = protocolSetup(false);
    val original = testing.getConfig();
    var scenario = original;
    var gas = scenario.getGasPrices(BASECHAIN);
    gas.other.gasPrice *= multiplier;
    scenario.setGasPrices(gas, BASECHAIN);
    expect(testing.setConfig(scenario)).toBeTrue();
    val before = testing.getAccountBalance(f.fees.address);
    val relayBefore = testing.getAccountBalance(f.feeRelay.address);
    val rent = protocolRent(f, 1500004);
    val trace = f
        .vault
        .sendAny(f.alice.address, rent.toCell(), { value: f.vault.minimumValue(0x52560005, 1) });
    expect(trace).toHaveSuccessfulTx<LeaseReport>({ to: f.vault.address });
    val relayBudget = f.feeRelay.minimumValue(0x52450001);
    expect(trace).toHaveSuccessfulTx<ForwardProtocolFee>({
        from: f.vault.address,
        to: f.feeRelay.address,
        value: PROTOCOL_FEE + relayBudget,
    });
    expect(trace).toHaveTx({ from: f.feeRelay.address, to: f.fees.address, value: PROTOCOL_FEE });
    expect(trace).toHaveTx({
        from: f.feeRelay.address,
        to: f.alice.address,
        value: relayBudget - actorFees(trace, f.feeRelay.address),
    });
    expect(testing.getAccountBalance(f.feeRelay.address)).toEqual(relayBefore);
    expectCommentTransfers(
        trace,
        f.feeRelay.address,
        f.fees.address,
        "Protocol fees".literalSlice(),
        1,
    );
    expect(
        testing.getAccountBalance(f.fees.address) - before +
            actorFees(trace, f.fees.address, false),
    ).toEqual(PROTOCOL_FEE);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(f.vault.vaultMoney().lockedRent).toEqual(0);
    val lease = RentalLease.fromAddress(f.vault.vaultRuntime().current!.load().lease);
    expect(protocolNftOwner()).toEqual(lease.address);
    protocolFinish(f, lease);
    storageRecoveryPayAndWithdraw(f);
    f.vault.sendClaimVaultSurplus(f.owner, 1, { value: accountingBudget() });
    expect(testing.getAccountBalance(f.vault.address)).toEqual(P_RESERVE);
    expect(testing.setConfig(original)).toBeTrue();
}

get fun `test protocol fees are sent at exact operating budgets`() {
    automaticProtocolFees(1);
}

get fun `test protocol fees are sent at exact operating budgets with fivefold gas`() {
    automaticProtocolFees(5);
}

get fun `test protocol fees are never sent before activation or after a fully refunded abort`() {
    val f = protocolSetup();
    val before = testing.getAccountBalance(f.fees.address);
    val pending = pendingLeaseForMutation(f, 1500005);
    expect(f.vault.vaultMoney().lockedRent).toEqual(PROTOCOL_PRICE);
    expect(testing.getAccountBalance(f.fees.address)).toEqual(before);
    testing.setNow(pending.leaseIdentity().startDeadline);
    f.vault.sendRetryCycle(f.bob.address, 2, { value: retryBudget(build("RentalLease"), true) });
    f.vault.sendRecoverVault(f.bob.address, 3, { value: vaultProbeBudget() });
    expect(f.vault.vaultMoney().lockedRent).toEqual(0);
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
    expect(f.vault.vaultMoney().refunds.get(f.alice.address).loadValue()).toEqual(PROTOCOL_PRICE);
    expect(
        f.vault.sendClaimRefund(f.bob.address, 4, f.alice.address, { value: accountingBudget() }),
    ).toHaveTx({ from: f.vault.address, to: f.alice.address, value: PROTOCOL_PRICE });
    expect(testing.getAccountBalance(f.fees.address)).toEqual(before);
}

get fun `test protocol fee send rollback is retried with accounting and no double payment`() {
    val f = protocolSetup();
    val rent = protocolRent(f, 1500006);
    val lease = predictedProtocolLease(f, rent, f.alice.address);
    val cursor = testing.createTraceIterationCursor(
        f.alice.address,
        createMessage({ dest: f.vault.address, value: f
                .vault
                .minimumValue(0x52560005, 1), bounce: BounceMode.Only256BitsOfBody, body: rent }),
    );
    val steps = cursor.executeTill<NftExcesses>({ to: lease.address });
    val report = steps.at(steps.size() - 1).outMessages.get(0);
    cursor.close();
    expect(protocolNftOwner()).toEqual(lease.address);
    val before = testing.getAccountBalance(f.fees.address);
    val money = f.vault.vaultMoney().toCell().hash();
    setRefundTestBalance(f.vault.address, PROTOCOL_PRICE + P_RESERVE - messageValue() / 2);
    val failed = net.send(lease.address, OutMessage { messageCell: report });
    expect(failed).toHaveTx({ to: f.vault.address, success: false });
    val desc = failed.at(0).tx.load().description.load();
    assert (desc is TlbTransOrd) throw 999;
    expect(desc.action.unwrap().load().resultCode).toEqual(37);
    expect(failed.findTransaction({ from: f.vault.address, to: f.feeRelay.address })).toEqual(null);
    expect(testing.getAccountBalance(f.fees.address)).toEqual(before);
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    expect(protocolNftOwner()).toEqual(lease.address);
    val retry = f
        .vault
        .sendRetryCycle(f.bob.address, 2, { value: retryBudget(build("RentalLease"), true) });
    expect(retry).toHaveSuccessfulTx<LeaseReport>({ to: f.vault.address });
    expect(retry).toHaveTx({ from: f.feeRelay.address, to: f.fees.address, value: PROTOCOL_FEE });
    expectCommentTransfers(
        retry,
        f.feeRelay.address,
        f.fees.address,
        "Protocol fees".literalSlice(),
        1,
    );
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(f.vault.vaultMoney().lockedRent).toEqual(0);
    val paid = testing.getAccountBalance(f.fees.address);
    lease.sendReconcileLease(f.bob.address, 3, { value: lease.minimumValue(0x524c0007) });
    protocolFinish(f, lease);
    expect(testing.getAccountBalance(f.fees.address)).toEqual(paid);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
}

get fun `test protocol fees cannot be redirected through vault recovery proof`() {
    val f = protocolSetup();
    val proof = independentRecoveryFactoryProof(f);
    var boot = f.factory.vaultRecord(vaultId(f.vault.vaultIdentity()))!.boot.load();
    var config = boot.config.load();
    config.protocolFeeRelay = f.owner;
    boot.config = config.toCell();
    val clone = RentalVault.fromStorage(boot);
    prepareProtocolAccount(clone.address);
    clone.deploy(f.bob.address, { value: TEST_PAY });
    expect(
        clone.sendRecoverVaultFromProof(f.owner, 1, proof, { value: accountingBudget() }),
    ).toHaveFailedTx({ to: clone.address, exitCode: ProtocolErrors.InvalidIdentity });
    expect(clone.vaultRuntime().factoryConfirmed).toBeFalse();
    expect(clone.vaultMoney().liabilities()).toEqual(0);
}

get fun `test protocol fees have no manual claim entrypoint`() {
    val f = protocolSetup();
    protocolStart(f, f.alice.address, 1500007);
    val money = f.vault.vaultMoney().toCell().hash();
    val before = testing.getAccountBalance(f.fees.address);
    val body = beginCell().storeUint(0x52560010, 32).storeUint(1, 64).endCell();
    expect(
        f.vault.sendAny(f.bob.address, body, { value: accountingBudget(), bounce: true }),
    ).toHaveFailedTx({ to: f.vault.address, exitCode: ProtocolErrors.UnknownMessage });
    expect(f.vault.vaultMoney().toCell().hash()).toEqual(money);
    expect(testing.getAccountBalance(f.fees.address)).toEqual(before);
}

get fun `test protocol fee admin updates the destination for existing and future vaults`() {
    val f = protocolSetup();
    val former = protocolStart(f, f.alice.address, 1510001);
    protocolFinish(f, former);
    val previousBalance = testing.getAccountBalance(f.fees.address);
    val recipient = testing.treasury("new protocol fee recipient");
    val relay = f.feeRelay;
    val budget = relay.minimumValue(0x52450002);
    expect(
        relay.sendSetProtocolFeeRecipient(
            f.owner,
            recipient.address,
            { value: budget, bounce: true },
        ),
    ).toHaveFailedTx({ to: relay.address, exitCode: ProtocolErrors.Unauthorized });
    expect(relay.feeRelayInfo().recipient).toEqual(f.fees.address);
    expect(
        relay.sendSetProtocolFeeRecipient(
            f.feeAdmin.address,
            relay.address,
            { value: budget, bounce: true },
        ),
    ).toHaveFailedTx({ to: relay.address, exitCode: ProtocolErrors.InvalidIdentity });
    expect(relay.feeRelayInfo().recipient).toEqual(f.fees.address);
    expect(
        relay.sendSetProtocolFeeRecipient(
            f.feeAdmin.address,
            recipient.address,
            { value: budget, bounce: true },
        ),
    ).toHaveSuccessfulTx<SetProtocolFeeRecipient>({ to: relay.address });
    expect(relay.feeRelayInfo().admin).toEqual(f.feeAdmin.address);
    expect(relay.feeRelayInfo().recipient).toEqual(recipient.address);
    expect(f.factory.factoryInfo().protocolFeeRelay).toEqual(relay.address);
    expect(f.vault.protocolFeeInfo().relay).toEqual(relay.address);

    val existing = protocolStart(f, f.alice.address, 1510002);
    protocolFinish(f, existing);
    expect(f.vault.vaultMoney().ownerDue).toEqual(2 * PROTOCOL_OWNER_PRICE);
    f
        .vault
        .sendWithdrawNft(f.owner, 1, f.vault.listingPolicy().revision, { value: withdrawBudget() });
    expect(protocolNftOwner()).toEqual(f.owner);
    var create = f.create;
    var request = create.request.load();
    request.nonce += 1;
    create.request = request.toCell();
    create.validUntil = blockchain.now() + 600;
    var second = f;
    second.vault = RentalVault.fromAddress(f.factory.vaultAddress(f.owner, request));
    expect(second.vault.address != f.vault.address).toBeTrue();
    prepareProtocolAccount(second.vault.address);
    expect(
        f.factory.sendAny(f.owner, create.toCell(), { value: f.factory.minimumValue(0x52460001) }),
    ).toHaveSuccessfulDeploy({ to: second.vault.address });
    protocolMoveNft(
        f.owner,
        second.vault.address,
        emptyProtocolPayload(),
        nftForwardValue(),
        f.nft,
    );
    expect(second.vault.protocolFeeInfo().relay).toEqual(relay.address);
    protocolStart(second, f.alice.address, 1510003);
    expect(second.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    expect(testing.getAccountBalance(f.fees.address)).toEqual(previousBalance);
}

get fun `test protocol fee relay rejects underfunding without spending its existing balance`() {
    val f = protocolSetup();
    val relay = f.feeRelay;
    val balance = testing.getAccountBalance(relay.address);
    val trace = relay.sendForwardProtocolFee(
        f.bob.address,
        PROTOCOL_FEE,
        f.bob.address,
        { value: PROTOCOL_FEE + relay.minimumValue(0x52450001) - 1, bounce: true },
    );
    expect(
        trace,
    ).toHaveFailedTx({ to: relay.address, exitCode: ProtocolErrors.InsufficientBudget });
    expect(trace.findTransaction({ from: relay.address, to: f.fees.address })).toEqual(null);
    expect(testing.getAccountBalance(relay.address)).toEqual(balance);
}

get fun `test a bounced protocol fee restores owner proceeds without blocking the rental`() {
    val f = protocolSetup();
    testing.setShardAccount(f.feeRelay.address, null);
    val rent = protocolRent(f, 1510004);
    val trace = f
        .vault
        .sendAny(f.alice.address, rent.toCell(), { value: f.vault.minimumValue(0x52560005, 1) });
    expect(trace).toHaveSuccessfulTx<LeaseReport>({ to: f.vault.address });
    expect(trace).toHaveSuccessfulTx({ from: f.feeRelay.address, to: f
            .vault
            .address, bounced: true });
    expect(trace.findTransaction({ from: f.feeRelay.address, to: f.fees.address })).toEqual(null);
    val lease = predictedProtocolLease(f, rent, f.alice.address);
    expect(protocolNftOwner()).toEqual(lease.address);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_PRICE);
    expectVaultSolvent(f);
    protocolFinish(f, lease);
    expectProtocolLeaseDeleted(lease);
    expect(
        f.vault.sendWithdrawProfit(f.owner, 1, { value: accountingBudget() }),
    ).toHaveTx({ from: f.vault.address, to: f.owner, value: PROTOCOL_PRICE });
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
}

fun beginProtocolFeeTransfer(f: ProtocolFixture): TxCursor {
    val rent = protocolRent(f, 1510005);
    val cursor = testing.createTraceIterationCursor(
        f.alice.address,
        createMessage({
            dest: f.vault.address,
            value: f.vault.minimumValue(0x52560005, 1),
            bounce: BounceMode.Only256BitsOfBody,
            body: rent,
        }),
    );
    val activated = cursor.executeTill<LeaseReport>({ to: f.vault.address });
    expect(activated).toHaveSuccessfulTx<LeaseReport>({ to: f.vault.address });
    expect(activated.findTransaction({ to: f.feeRelay.address })).toEqual(null);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
    return cursor;
}

fun expectProtocolFeeRecipientUpdate(f: ProtocolFixture, recipient: address) {
    val update = f
        .feeRelay
        .sendSetProtocolFeeRecipient(
            f.feeAdmin.address,
            recipient,
            { value: f.feeRelay.minimumValue(0x52450002), bounce: true },
        );
    expect(update).toHaveSuccessfulTx<SetProtocolFeeRecipient>({ to: f.feeRelay.address });
    expect(f.feeRelay.feeRelayInfo().recipient).toEqual(recipient);
}

fun protocolFeeRecipientDuringTransfer(updateFirst: bool) {
    val f = protocolSetup();
    val replacement = testing.treasury("replacement protocol fee recipient").address;
    val original = f.fees.address;
    val paidTo = updateFirst ? replacement : original;
    val unpaid = updateFirst ? original : replacement;
    val unpaidBefore = testing.getAccountBalance(unpaid);
    val cursor = beginProtocolFeeTransfer(f);
    if (updateFirst) {
        expectProtocolFeeRecipientUpdate(f, replacement);
    }
    val paid = cursor.executeAllRemaining();
    cursor.close();
    if (!updateFirst) {
        expectProtocolFeeRecipientUpdate(f, replacement);
    }
    expect(paid).toHaveSuccessfulTx<ForwardProtocolFee>({
        from: f.vault.address,
        to: f.feeRelay.address,
    });
    expect(paid).toHaveTx({ from: f.feeRelay.address, to: paidTo, value: PROTOCOL_FEE });
    expectCommentTransfers(paid, f.feeRelay.address, paidTo, "Protocol fees".literalSlice(), 1);
    expect(testing.getAccountBalance(unpaid)).toEqual(unpaidBefore);
    val lease = RentalLease.fromAddress(f.vault.vaultRuntime().current!.load().lease);
    val finished = protocolFinish(f, lease);
    expect(
        finished.findTransaction({ from: f.vault.address, to: f.feeRelay.address }),
    ).toEqual(null);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_OWNER_PRICE);
}

get fun `test protocol fee uses the new recipient when the update reaches the relay first`() {
    protocolFeeRecipientDuringTransfer(true);
}

get fun `test protocol fee uses the old recipient when the transfer reaches the relay first`() {
    protocolFeeRecipientDuringTransfer(false);
}

get fun `test active relay rejection restores the exact protocol fee and permits return`() {
    val f = protocolSetup();
    val recipientBefore = testing.getAccountBalance(f.fees.address);
    val relayBefore = testing.getAccountBalance(f.feeRelay.address);
    val cursor = beginProtocolFeeTransfer(f);
    val lease = RentalLease.fromAddress(f.vault.vaultRuntime().current!.load().lease);
    val original = testing.getConfig();
    var updated = original;
    var gas = updated.getGasPrices(BASECHAIN);
    gas.other.gasPrice = gas.other.gasPrice * 21 / 20;
    updated.setGasPrices(gas, BASECHAIN);
    expect(testing.setConfig(updated)).toBeTrue();

    val bounced = cursor.executeAllRemaining();
    cursor.close();
    expect(testing.setConfig(original)).toBeTrue();
    expect(bounced).toHaveFailedTx<ForwardProtocolFee>({
        to: f.feeRelay.address,
        exitCode: ProtocolErrors.InsufficientBudget,
    });
    expect(bounced).toHaveSuccessfulTx({ from: f.feeRelay.address, to: f
            .vault
            .address, bounced: true });
    expect(testing.isDeployed(f.feeRelay.address)).toBeTrue();
    expect(testing.getAccountBalance(f.feeRelay.address)).toEqual(relayBefore);
    expect(testing.getAccountBalance(f.fees.address)).toEqual(recipientBefore);
    expect(f.vault.vaultMoney().ownerDue).toEqual(PROTOCOL_PRICE);
    expectVaultSolvent(f);
    protocolFinish(f, lease);
    expect(
        f.vault.sendWithdrawProfit(f.owner, 1, { value: accountingBudget() }),
    ).toHaveTx({ from: f.vault.address, to: f.owner, value: PROTOCOL_PRICE });
    expect(f.vault.vaultMoney().ownerDue).toEqual(0);
}

fun expectRejectedProtocolFeeCommand(
    relay: ProtocolFeeRelay,
    sender: address,
    body: cell,
    value: coins,
    exitCode: int,
) {
    val balance = testing.getAccountBalance(relay.address);
    val config = relay.feeRelayInfo().toCell().hash();
    val trace = relay.sendAny(sender, body, { value, bounce: true });
    expect(trace).toHaveFailedTx({ to: relay.address, exitCode });
    expect(trace.at(0).outMessages.size()).toEqual(1);
    expect(trace).toHaveTx({ from: relay.address, to: sender, bounced: true });
    expect(testing.getAccountBalance(relay.address)).toEqual(balance);
    expect(relay.feeRelayInfo().toCell().hash()).toEqual(config);
}

get fun `test protocol fee relay rejects invalid commands without spending funds or changing recipient`() {
    val f = protocolSetup();
    val relay = f.feeRelay;
    val admin = f.feeAdmin.address;
    val adminBudget = relay.minimumValue(0x52450002);
    expectRejectedProtocolFeeCommand(
        relay,
        admin,
        beginCell().storeUint(1, 1).endCell(),
        adminBudget,
        ProtocolErrors.UnknownMessage,
    );
    expectRejectedProtocolFeeCommand(
        relay,
        admin,
        beginCell().storeUint(0xffffffff, 32).endCell(),
        adminBudget,
        ProtocolErrors.UnknownMessage,
    );
    expectRejectedProtocolFeeCommand(
        relay,
        admin,
        beginCell().storeUint(0x52450002, 32).endCell(),
        adminBudget,
        9,
    );
    expectRejectedProtocolFeeCommand(
        relay,
        f.bob.address,
        ForwardProtocolFee {
            amount: 0,
            refundTo: f.bob.address,
        }.toCell(),
        relay.minimumValue(0x52450001),
        ProtocolErrors.InvalidTerms,
    );
    expectRejectedProtocolFeeCommand(
        relay,
        admin,
        SetProtocolFeeRecipient { recipient: f.bob.address }.toCell(),
        adminBudget - 1,
        ProtocolErrors.InsufficientBudget,
    );
}
