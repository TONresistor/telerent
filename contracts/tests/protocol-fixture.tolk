import "@acton/build"
import "@acton/emulation/network"
import "@acton/emulation/testing"
import "@acton/testing/expect"
import "@wrappers/ProtocolFeeRelay.gen"
import "@wrappers/RentalFactory.gen"
import "@wrappers/RentalLease.gen"
import "@wrappers/RentalVault.gen"
import "@contracts/shared/helpers"
import "@contracts/shared/messages"
import "@contracts/shared/standard-messages"
import "@contracts/shared/storage"

const PROTOCOL_NFT = address("0:42deb2cd1314c5fd694864e2546c143875c818379b945261058012bde5121c90")
const PROTOCOL_NOW = 2000000000
const PROTOCOL_PRICE = grams("1")
const PROTOCOL_OWNER_PRICE = grams("0.98")
const PROTOCOL_FEE = grams("0.02")
const PROTOCOL_DURATION = 86400

struct ProtocolNftData {
    initialized: int
    index: int
    collection: address
    owner: address?
    content: cell?
}

struct (0x371638ae) ProtocolCancelAuction {
    queryId: uint64
}

struct ProtocolFixture {
    nft: address
    factory: RentalFactory
    vault: RentalVault
    owner: address
    alice: Treasury
    bob: Treasury
    fees: Treasury
    feeRelay: ProtocolFeeRelay
    feeAdmin: Treasury
    create: CreateVault
}

struct ProtocolLocalAccounts {
    remoteNft: address
    remoteOwner: address
    prepared: map<address, bool> = []
}

fun ownerProceeds(price: coins): coins {
    return price - price / 50 as coins;
}

const TEST_PAY = grams("0.4")

fun protocolFeeConfig(): FactoryConfig {
    return {
        refundAddress: PROTOCOL_NFT,
        protocolFeeRelay: PROTOCOL_NFT,
        networkId: -239,
        version: 1,
        vaultCode: build("RentalVault"),
        leaseCode: build("RentalLease"),
    };
}

fun prepareProtocolAccount(account: address) {
    var local = ProtocolLocalAccounts.fromCell(contract.getData());
    assert (
        account != PROTOCOL_NFT && account != local.remoteNft && account != local.remoteOwner
    ) throw 999;
    if (!local.prepared.exists(account)) {
        testing.setShardAccount(account, null);
        local.prepared.set(account, true);
        contract.setData(local.toCell());
    }
}

fun prepareProtocolLease(f: ProtocolFixture, rent: Rent, renter: address) {
    prepareProtocolAccount(predictedProtocolLease(f, rent, renter).address);
}

fun protocolNftOwner(nft: address = PROTOCOL_NFT): address {
    return net.runGetMethod<ProtocolNftData>(nft, "get_nft_data").owner!;
}

fun protocolMoveNft(
    from: address,
    to: address,
    payload: NftPayload,
    forward: coins = grams("0.06"),
    nft: address = PROTOCOL_NFT,
): SendResultList {
    return net.send(
        from,
        createMessage({
            dest: nft,
            value: grams("0.3"),
            bounce: BounceMode.Only256BitsOfBody,
            body: NftTransfer {
                queryId: 123,
                newOwner: to,
                responseDestination: from,
                customPayload: null,
                forwardAmount: forward,
                forwardPayload: payload,
            },
        }),
    );
}

fun protocolSetup(
    autoRelist: bool = true,
    deposit: bool = true,
    createFirst: bool = true,
    nft: address = PROTOCOL_NFT,
    cancelSale: bool = true,
): ProtocolFixture {
    testing.setNow(PROTOCOL_NOW);
    testing.setChecksigIgnore(false);
    val nftData = net.runGetMethod<ProtocolNftData>(nft, "get_nft_data");
    expect(nftData.initialized).toEqual(-1);
    val owner = nftData.owner!;
    contract.setData(
        ProtocolLocalAccounts {
            remoteNft: nft,
            remoteOwner: owner,
        }.toCell(),
    );
    if (cancelSale) {
        expect(
            net.send(
                owner,
                createMessage({
                    dest: nft,
                    value: grams("0.1"),
                    bounce: BounceMode.NoBounce,
                    body: ProtocolCancelAuction { queryId: 0 },
                }),
            ),
        ).toHaveSuccessfulTx<ProtocolCancelAuction>({ to: nft });
    }
    expect(protocolNftOwner(nft)).toEqual(owner);
    val alice = testing.treasury("protocol alice");
    val bob = testing.treasury("protocol bob");
    val fees = testing.treasury("protocol fees");
    val feeAdmin = testing.treasury("protocol fee admin");
    val feeRelay = ProtocolFeeRelay.fromStorage({ admin: feeAdmin.address, recipient: fees.address });
    prepareProtocolAccount(feeRelay.address);
    expect(
        feeRelay.deploy(feeAdmin.address, { value: P_RESERVE }),
    ).toHaveSuccessfulDeploy({ to: feeRelay.address });
    val factory = RentalFactory.fromStorage({ config: FactoryConfig {
            refundAddress: alice.address,
            protocolFeeRelay: feeRelay.address,
            networkId: -239,
            version: P_PROTOCOL_VERSION,
            vaultCode: build("RentalVault"),
            leaseCode: build("RentalLease"),
        }.toCell() });
    prepareProtocolAccount(factory.address);
    expect(
        factory.deploy(alice.address, { value: grams("1") }),
    ).toHaveSuccessfulDeploy({ to: factory.address });
    val request = VaultRequest {
        networkId: -239,
        factory: factory.address,
        nft,
        nonce: 1,
        version: P_PROTOCOL_VERSION,
        policy: ListingPolicy {
            pricePerDay: PROTOCOL_PRICE,
            minDays: 1,
            maxDays: 1,
            autoRelist,
        }.toCell(),
    }.toCell();
    val validUntil = PROTOCOL_NOW + 600;
    val create = CreateVault {
        queryId: 1,
        validUntil,
        request,
    };
    val vault = RentalVault.fromAddress(factory.vaultAddress(owner, request.load()));
    prepareProtocolAccount(vault.address);
    if (createFirst) {
        expect(
            factory.sendAny(owner, create.toCell(), { value: grams("0.6") }),
        ).toHaveSuccessfulDeploy({ to: vault.address });
        expect(factory.vaultRecord(vaultId(vault.vaultIdentity()))!.ready).toBeTrue();
    }
    if (deposit) {
        expect(
            protocolMoveNft(owner, vault.address, emptyProtocolPayload(), nftForwardValue(), nft),
        ).toHaveSuccessfulTx<NftOwnershipAssigned>({ to: vault.address });
        expect(protocolNftOwner(nft)).toEqual(vault.address);
        expect(vault.vaultRuntime().phase).toEqual(VaultPhase.Ready);
    }
    return {
        nft,
        factory,
        vault,
        owner,
        alice,
        bob,
        fees,
        feeRelay,
        feeAdmin,
        create,
    };
}

fun protocolRent(f: ProtocolFixture, proofKey: uint256, days: uint16 = 0): Rent {
    val p = f.vault.listingPolicy();
    val rentalDays = days == 0 ? p.minDays : days;
    val rent = Rent {
        queryId: 1,
        validUntil: blockchain.now() + 600,
        request: RentRequest {
            networkId: -239,
            vault: f.vault.address,
            sequence: f.vault.vaultRuntime().sequence + 1,
            revision: p.revision,
            quote: LeaseQuote {
                price: f.vault.quotePrice(rentalDays),
                duration: rentalDays * P_SECONDS_PER_DAY,
                proofKey,
            }.toCell(),
        }.toCell(),
    };
    prepareProtocolLease(f, rent, f.alice.address);
    prepareProtocolLease(f, rent, f.bob.address);
    return rent;
}

fun protocolStart(f: ProtocolFixture, renter: address, proofKey: uint256): RentalLease {
    val rent = protocolRent(f, proofKey);
    prepareProtocolLease(f, rent, renter);
    val price = rent.request.load().quote.load().price;
    val trace = f.vault.sendAny(renter, rent.toCell(), { value: price + grams("0.8") });
    expect(trace).toHaveSuccessfulTx<LeaseReport>({ to: f.vault.address });
    if (price / 50 > 0) {
        val recipient = f.feeRelay.feeRelayInfo().recipient;
        expect(trace).toHaveTx({ from: f.feeRelay.address, to: recipient, value: price / 50 });
    } else {
        expect(
            trace.findTransaction({ from: f.vault.address, to: f.feeRelay.address }),
        ).toEqual(null);
    }
    expect(f.vault.vaultRuntime().phase).toEqual(VaultPhase.Active);
    val lease = RentalLease.fromAddress(f.vault.vaultRuntime().current!.load().lease);
    expect(lease.leaseState().phase).toEqual(LeasePhase.Active);
    expect(protocolNftOwner(f.nft)).toEqual(lease.address);
    return lease;
}

fun predictedProtocolLease(f: ProtocolFixture, rent: Rent, renter: address): RentalLease {
    val t = rent.request.load();
    val receipt = f.vault.cycleReceipt(t.sequence);
    val id = LeaseIdentity {
        vault: f.vault.address,
        nft: f.nft,
        sequence: t.sequence,
        revision: t.revision,
        startDeadline: receipt != null
            ? receipt.identity.load().startDeadline
            : blockchain.now() + P_START_TIMEOUT,
        parties: LeaseParties {
            owner: f.owner,
            renter,
        }.toCell(),
        quote: t.quote,
    }.toCell();
    return RentalLease.fromAddress(leaseDeployment(id, build("RentalLease")).calculateAddress());
}

fun protocolFinish(f: ProtocolFixture, lease: RentalLease): SendResultList {
    testing.setNow(lease.leaseState().expiresAt);
    val finish = lease.sendFinishLease(f.bob.address, 1, { value: grams("0.5") });
    expect(finish).toHaveSuccessfulTx<NftOwnershipAssigned>({ to: f.vault.address });
    expect(finish).toHaveSuccessfulTx<ReturnConfirmed>({ to: lease.address });
    expect(protocolNftOwner(f.nft)).toEqual(f.vault.address);
    expectProtocolLeaseDeleted(lease);
    return finish;
}

fun expectProtocolLeaseDeleted(lease: RentalLease) {
    expect(testing.isDeployed(lease.address)).toBeFalse();
    expect(testing.getAccountBalance(lease.address)).toEqual(0);
}

fun protocolLeaseReceipt(f: ProtocolFixture, lease: RentalLease): VaultCycle {
    val receipts = f.vault.vaultRuntime().receipts;
    var entry = receipts.findFirst();
    while (entry.isFound) {
        val cycle = entry.loadValue().load();
        if (cycle.lease == lease.address) {
            return cycle;
        }
        entry = receipts.iterateNext(entry);
    }
    throw 999;
}
