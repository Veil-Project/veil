// Copyright (c) 2026 The Veil developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Tests for the -autoconvert failure handling (wallet.cpp AutoConvertToRingCT):
// a conversion transaction that is rejected by the mempool must leave no
// trace in the wallet — no transaction record, no inputs stuck in the
// pending-spend state, no balance change — and the backoff must delay the
// next attempt. This is the one part of the feature that mainnet happy-path
// testing cannot exercise.

#include <test/test_veil.h>

#include <consensus/validation.h>
#include <policy/policy.h>
#include <script/interpreter.h>
#include <index/txindex.h>
#include <txdb.h>
#include <txmempool.h>
#include <util/time.h>
#include <validation.h>
#include <validationinterface.h>
#include <veil/ringct/anonwallet.h>
#include <veil/ringct/blind.h>
#include <veil/ringct/stealth.h>
#include <veil/ringct/temprecipient.h>
#include <veil/zerocoin/zwallet.h>
#include <wallet/wallet.h>

#include <boost/test/unit_test.hpp>
#include <net.h>
#include <wallet/coincontrol.h>

namespace {

//! Depth the autoconvert selector requires (AUTOCONVERT_MIN_DEPTH in
//! wallet.cpp) plus margin, on top of the CoinbaseMaturity() blocks the
//! TestChain100Setup fixture already mined.
constexpr int EXTRA_BLOCKS = 15;

struct AutoConvertTestingSetup : public TestChain100Setup {
    std::shared_ptr<CWallet> wallet;
    AnonWallet* panonwallet{nullptr};
    CScript coinbaseScript;

    AutoConvertTestingSetup()
    {
        // The anon wallet needs the stealth and blinding secp256k1 contexts
        // that AppInitMain normally starts; BasicTestingSetup only starts the
        // base ECC context.
        ECC_Start_Stealth();
        ECC_Start_Blinding();

        // ConnectBlock writes zerocoin accumulator checksums every ten blocks
        // (first at height 20), so a chain extended past the fixture's default
        // needs the zerocoin db that AppInitMain normally creates. In-memory,
        // like the fixture's pblocktree/pcoinsdbview.
        pzerocoinDB.reset(new CZerocoinDB(1 << 23, true /* fMemory */));

        // Extend the chain so the early coinbases clear both coinbase
        // maturity and the 12-confirmation floor the converter requires.
        // These are X16RT proof-of-work blocks; after the PowUpdateTimestamp
        // GetNextWorkRequired always returns the pow limit for them, so any
        // number of blocks can be mined at constant difficulty.
        coinbaseScript = CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG;
        for (int i = 0; i < EXTRA_BLOCKS; i++) {
            CBlock b = CreateAndProcessBlock({}, coinbaseScript);
            m_coinbase_txns.push_back(b.vtx[0]);
        }

        // Wallet wired the same way CWallet::CreateWalletFromFile does it:
        // HD seed first (the zerocoin and anon wallet master keys derive from
        // it), then the zerocoin wallet, then the anon wallet on its own mock
        // database.
        wallet = std::make_shared<CWallet>("autoconvert-mock", WalletDatabase::CreateMock());
        bool fFirstRun;
        wallet->LoadWallet(fFirstRun);
        wallet->SetHDSeed(wallet->GenerateNewSeed());

        CzWallet* zwallet = new CzWallet(wallet.get());
        wallet->setZWallet(zwallet);

        std::shared_ptr<WalletDatabase> anonDatabase = WalletDatabase::CreateMock();
        {
            // Batches only create the backing (in-memory) db file when opened
            // with 'c' in the mode; AnonWallet's own batches open "r+".
            WalletBatch batch(*anonDatabase, "cr+");
        }
        panonwallet = new AnonWallet(wallet, "anonwallet", anonDatabase);
        CExtKey extMasterAnon;
        BOOST_REQUIRE(wallet->GetAnonWalletSeed(extMasterAnon));
        BOOST_REQUIRE(panonwallet->Initialise(&extMasterAnon));
        wallet->SetAnonWallet(panonwallet);
        wallet->SetBroadcastTransactions(true);
        // As -autoconvert=1 would at startup.
        wallet->SetAutoConvert(true);

        // Hand the fixture's coinbase key to the wallet and pick up all the
        // mined coinbases.
        {
            LOCK(wallet->cs_wallet);
            wallet->AddKeyPubKey(coinbaseKey, coinbaseKey.GetPubKey());
        }
        WalletRescanReserver reserver(wallet.get());
        BOOST_REQUIRE(reserver.reserve());
        wallet->ScanForWalletTransactions(chainActive.Genesis(), nullptr, reserver, true /* fUpdate */);
    }

    ~AutoConvertTestingSetup()
    {
        SetMockTime(0);
        mempool.clear();
        wallet->SetAnonWallet(nullptr);
        delete panonwallet;
        pzerocoinDB.reset();
        ECC_Stop_Stealth();
        ECC_Stop_Blinding();
    }

    //! Find the coinbase output paying the fixture's script (the miner
    //! payment; Veil coinbases can carry additional budget outputs).
    bool FindMinerOutput(const CTransactionRef& coinbase, int& nOut, CAmount& nValue) const
    {
        for (size_t i = 0; i < coinbase->vpout.size(); i++) {
            const CTxOutBase* pout = coinbase->vpout[i].get();
            if (!pout->IsStandardOutput())
                continue;
            if (*pout->GetPScriptPubKey() == coinbaseScript && pout->GetValue() > 0) {
                nOut = (int)i;
                nValue = pout->GetValue();
                return true;
            }
        }
        return false;
    }

    //! Build and sign a transaction spending a fixture coinbase directly with
    //! the coinbase key, without going through the wallet. Submitted to the
    //! mempool, it conflicts with any wallet transaction that later selects
    //! the same coinbase — the wallet does not see foreign mempool spends, so
    //! its next conversion attempt is guaranteed to fail mempool acceptance.
    CMutableTransaction BuildForeignSpend(const CTransactionRef& coinbase) const
    {
        int nOut = -1;
        CAmount nValue = 0;
        BOOST_REQUIRE(FindMinerOutput(coinbase, nOut, nValue));

        CMutableTransaction tx;
        tx.nVersion = 1;
        tx.vin.resize(1);
        tx.vin[0].prevout = COutPoint(coinbase->GetHash(), nOut);

        OUTPUT_PTR<CTxOutStandard> out = MAKE_OUTPUT<CTxOutStandard>();
        out->nValue = nValue - CENT; // 0.01 VEIL fee
        out->scriptPubKey = coinbaseScript;
        tx.vpout.push_back(out);

        std::vector<unsigned char> vchSig;
        std::vector<uint8_t> vchAmount(8);
        memcpy(vchAmount.data(), &nValue, 8);
        uint256 hash = SignatureHash(coinbaseScript, tx, 0, SIGHASH_ALL, vchAmount, SigVersion::BASE);
        BOOST_REQUIRE(coinbaseKey.Sign(hash, vchSig));
        vchSig.push_back((unsigned char)SIGHASH_ALL);
        tx.vin[0].scriptSig << vchSig;
        return tx;
    }

    size_t CountAvailableCoins() const
    {
        LOCK2(cs_main, wallet->cs_wallet);
        std::vector<COutput> vCoins;
        wallet->AvailableCoins(vCoins);
        return vCoins.size();
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(autoconvert_tests, AutoConvertTestingSetup)

// End-to-end: a mempool-rejected conversion unwinds completely, the failure
// backoff delays the next attempt, and a later attempt converts for real.
BOOST_AUTO_TEST_CASE(autoconvert_mempool_reject_unwinds)
{
    const size_t nRecordsBefore = panonwallet->mapRecords.size();
    const size_t nWalletTxsBefore = wallet->mapWallet.size();
    const size_t nCoinsBefore = CountAvailableCoins();
    const CAmount nBalanceBefore = wallet->GetAvailableBalance();
    BOOST_REQUIRE(nCoinsBefore > 0);
    BOOST_REQUIRE(nBalanceBefore > 0);

    // Occupy one of the wallet's mature coinbases in the mempool from the
    // outside. The converter selects every eligible output (equal values,
    // well under the 32-input cap), so its transaction must conflict.
    CMutableTransaction foreignSpend = BuildForeignSpend(m_coinbase_txns[0]);
    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_REQUIRE_MESSAGE(
            AcceptToMemoryPool(mempool, state, MakeTransactionRef(foreignSpend), nullptr, nullptr, false, 0),
            "foreign conflict spend rejected: " + FormatStateMessage(state));
    }
    BOOST_REQUIRE_EQUAL(mempool.size(), 1U);

    // First call after startup only arms the jittered timer (60..600s);
    // advance mock time past the maximum jitter to reach the attempt.
    const int64_t nStart = GetTime();
    SetMockTime(nStart);
    wallet->AutoConvertToRingCT();
    SetMockTime(nStart + 700);
    wallet->AutoConvertToRingCT();

    // The build succeeded (record saved, inputs marked pending-spend), the
    // mempool test-accept failed on the conflict, and the unwind must have
    // erased every trace: no record, no wallet transaction, nothing in the
    // mempool beyond the foreign spend, and the full balance spendable.
    BOOST_CHECK_EQUAL(mempool.size(), 1U);
    BOOST_CHECK_EQUAL(panonwallet->mapRecords.size(), nRecordsBefore);
    BOOST_CHECK_EQUAL(wallet->mapWallet.size(), nWalletTxsBefore);
    BOOST_CHECK_EQUAL(CountAvailableCoins(), nCoinsBefore);
    BOOST_CHECK_EQUAL(wallet->GetAvailableBalance(), nBalanceBefore);

    // Backoff — and proof the failure path really executed. A failed attempt
    // schedules the next one exactly 10 minutes out (5min << 1), while a
    // NOTHING_TO_CONVERT pass reschedules within at most 9 minutes. Probing
    // in between (at +570s) with the conflict cleared discriminates the two:
    // a genuine failure is still backed off (nothing converts), whereas an
    // attempt that never really happened would convert right here and fail
    // the mempool-empty check below.
    mempool.clear();
    SetMockTime(nStart + 700 + 570);
    wallet->AutoConvertToRingCT();
    BOOST_CHECK_EQUAL(mempool.size(), 0U);
    BOOST_CHECK_EQUAL(panonwallet->mapRecords.size(), nRecordsBefore);

    // Past the backoff window the conversion must go through: one
    // transaction in the mempool, committed to the wallet, with the anon
    // record keyed by the same txid, and basecoin balance reduced.
    SetMockTime(nStart + 700 + 15 * 60);
    wallet->AutoConvertToRingCT();

    BOOST_REQUIRE_EQUAL(mempool.size(), 1U);
    std::vector<uint256> vtxid;
    mempool.queryHashes(vtxid);
    const uint256& txidConversion = vtxid[0];

    BOOST_CHECK_EQUAL(panonwallet->mapRecords.size(), nRecordsBefore + 1);
    BOOST_CHECK(panonwallet->mapRecords.count(txidConversion));
    BOOST_REQUIRE(wallet->mapWallet.count(txidConversion));
    BOOST_CHECK(wallet->GetAvailableBalance() < nBalanceBefore);

    // The conversion is a genuine batch (every mature coinbase selected, well
    // over a handful of inputs) and its outputs are CT, not basecoin.
    const CTransactionRef& txConversion = wallet->mapWallet.at(txidConversion).tx;
    BOOST_CHECK(txConversion->vin.size() >= 10);
    bool fHasCTOutput = false;
    for (const auto& pout : txConversion->vpout) {
        if (pout->GetType() == OUTPUT_CT)
            fHasCTOutput = true;
    }
    BOOST_CHECK(fHasCTOutput);
}

// The do/undo symmetry of the wallet-state side effect itself:
// MarkInputsAsPendingSpend + SaveRecord (what AddStandardInputs and
// AddBlindedInputs do at build time) followed by UnwindPendingTransaction
// must restore the source outputs exactly.
// #1033: auto-convert can be turned on and off while running (setautoconvert),
// and records what it did for getwalletinfo.
BOOST_AUTO_TEST_CASE(autoconvert_toggle_and_status)
{
    int64_t nTime = GetTime();
    auto Pass = [&]() {
        nTime += 700; // past the largest jittered delay
        SetMockTime(nTime);
        wallet->AutoConvertToRingCT();
    };

    // Off: nothing happens, however long it waits.
    wallet->SetAutoConvert(false);
    BOOST_CHECK(!wallet->IsAutoConvertEnabled());
    for (int i = 0; i < 3; i++)
        Pass();
    BOOST_CHECK_EQUAL(mempool.size(), 0U);
    BOOST_CHECK_EQUAL(wallet->GetAutoConvertStatus().nConverted, 0);

    // On: the first pass only schedules (and reports when), the next converts.
    wallet->SetAutoConvert(true);
    BOOST_CHECK(wallet->IsAutoConvertEnabled());
    Pass();
    BOOST_CHECK_EQUAL(mempool.size(), 0U);
    const int64_t nNext = wallet->GetAutoConvertStatus().next_attempt;
    BOOST_CHECK(nNext > nTime && nNext <= nTime + 600);
    Pass();
    BOOST_REQUIRE_EQUAL(mempool.size(), 1U);

    const AutoConvertStatus status = wallet->GetAutoConvertStatus();
    BOOST_CHECK_EQUAL(status.nConverted, 1);
    BOOST_CHECK(mempool.exists(status.last_txid));
    BOOST_CHECK_EQUAL(status.last_direction, "basecoin->CT");
    BOOST_CHECK_EQUAL(status.last_time, nTime);
    BOOST_CHECK(status.last_error.empty());
}

BOOST_AUTO_TEST_CASE(unwind_restores_pending_spend)
{
    LOCK(wallet->cs_wallet);

    const uint256 txidSource = InsecureRand256();
    const uint256 txidSpend = InsecureRand256();

    CTransactionRecord rtxSource;
    COutputRecord rec;
    rec.n = 0;
    rec.nType = OUTPUT_CT;
    rec.nFlags = ORF_OWNED;
    rec.SetValue(5 * COIN);
    rtxSource.InsertOutput(rec);
    panonwallet->mapRecords[txidSource] = rtxSource;
    BOOST_REQUIRE(panonwallet->SaveRecord(txidSource, rtxSource));

    CTransactionRecord rtxSpend;
    rtxSpend.vin.push_back(COutPoint(txidSource, 0));
    panonwallet->mapRecords[txidSpend] = rtxSpend;
    BOOST_REQUIRE(panonwallet->SaveRecord(txidSpend, rtxSpend));
    panonwallet->MarkInputsAsPendingSpend(rtxSpend.vin);

    // Build-time state: the source output is unusable.
    {
        const COutputRecord* pout = panonwallet->mapRecords.at(txidSource).GetOutput(0);
        BOOST_REQUIRE(pout);
        BOOST_CHECK(pout->nFlags & ORF_PENDING_SPEND);
        BOOST_CHECK(pout->IsSpent(true /* fIncludePendingSpend */));
    }

    panonwallet->UnwindPendingTransaction(txidSpend);

    // The failed spend's record is gone and the source output is spendable
    // again, with no residual flags.
    BOOST_CHECK_EQUAL(panonwallet->mapRecords.count(txidSpend), 0U);
    {
        const COutputRecord* pout = panonwallet->mapRecords.at(txidSource).GetOutput(0);
        BOOST_REQUIRE(pout);
        BOOST_CHECK(!(pout->nFlags & ORF_PENDING_SPEND));
        BOOST_CHECK(!pout->IsSpent(true /* fIncludePendingSpend */));
    }
}

// Issue #625: after an unclean shutdown the anon (RingCT) index can hold
// entries for blocks that never reached the chain state. When the node then
// reconnects such a block, ConnectBlock finds its RingCT outputs "already" in
// the index above the last valid entry, repairs the index (RollBackRCTIndex)
// and must then carry on connecting the block. It used to return false after
// the repair, failing the block with no error state ("Failed to connect best
// block (code 0)"), so the first restart after a bad shutdown always failed.
//
// It lives here because this fixture's wallet can produce a real block with
// RingCT outputs (basecoin -> CT -> RingCT).
BOOST_AUTO_TEST_CASE(rct_index_repair_reconnects_block)
{
    RegisterValidationInterface(wallet.get());

    // Convert basecoin to CT, then (once that is 12 deep) CT to RingCT, mining
    // each conversion into a block. The first call only arms the timer, and a
    // conversion may take more than one transaction.
    int64_t nTime = GetTime();
    auto ConvertAndMine = [&](OutputTypes type) -> std::vector<CTransactionRef> {
        nTime += 700;
        SetMockTime(nTime);
        wallet->AutoConvertToRingCT();
        nTime += 700;
        SetMockTime(nTime);
        wallet->AutoConvertToRingCT();
        std::vector<uint256> vtxid;
        mempool.queryHashes(vtxid);
        BOOST_REQUIRE(!vtxid.empty());
        std::vector<CTransactionRef> vtx;
        std::vector<CMutableTransaction> vmtx;
        bool fHasType = false;
        for (const uint256& txid : vtxid) {
            CTransactionRef tx = mempool.get(txid);
            BOOST_REQUIRE(tx);
            for (const auto& pout : tx->vpout)
                fHasType |= pout->IsType(type);
            vtx.push_back(tx);
            vmtx.emplace_back(*tx);
        }
        BOOST_REQUIRE(fHasType);
        CreateAndProcessBlock(vmtx, coinbaseScript);
        SyncWithValidationInterfaceQueue();
        BOOST_REQUIRE_EQUAL(mempool.size(), 0U);
        return vtx;
    };

    ConvertAndMine(OUTPUT_CT);
    for (int i = 0; i < 12; i++)
        CreateAndProcessBlock({}, coinbaseScript);
    SyncWithValidationInterfaceQueue();

    const std::vector<CTransactionRef> vtxToRingCT = ConvertAndMine(OUTPUT_RINGCT);

    // Block B: the tip, holding the RingCT outputs. Note their index entries.
    CBlockIndex* pindexB;
    std::vector<std::pair<CCmpPubKey, int64_t>> vLinks;
    std::vector<CAnonOutput> vOutputs;
    {
        LOCK(cs_main);
        pindexB = chainActive.Tip();
        BOOST_REQUIRE(pindexB->nAnonOutputs > pindexB->pprev->nAnonOutputs);
        for (const CTransactionRef& tx : vtxToRingCT) for (const auto& pout : tx->vpout) {
            if (!pout->IsType(OUTPUT_RINGCT))
                continue;
            const CCmpPubKey& pk = ((CTxOutRingCT*)pout.get())->pk;
            int64_t nIndex;
            BOOST_REQUIRE(pblocktree->ReadRCTOutputLink(pk, nIndex));
            BOOST_REQUIRE(nIndex > pindexB->pprev->nAnonOutputs);
            CAnonOutput ao;
            BOOST_REQUIRE(pblocktree->ReadRCTOutput(nIndex, ao));
            vLinks.emplace_back(pk, nIndex);
            vOutputs.push_back(ao);
        }
        BOOST_REQUIRE(!vLinks.empty());
    }
    const int64_t nAnonOutputsB = pindexB->nAnonOutputs;

    // Disconnect B, which erases its anon index entries...
    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_REQUIRE(InvalidateBlock(state, Params(), pindexB));
        BOOST_REQUIRE(chainActive.Tip() == pindexB->pprev);
        for (const auto& link : vLinks) {
            int64_t nIndex;
            BOOST_REQUIRE(!pblocktree->ReadRCTOutputLink(link.first, nIndex));
        }
    }
    {
        CValidationState state;
        BOOST_REQUIRE(ActivateBestChain(state, Params()));
    }

    // ...then put them back, which is what an unclean shutdown leaves: the anon
    // index flushed with B's outputs while the chain state still ends at B's
    // parent.
    {
        LOCK(cs_main);
        for (size_t i = 0; i < vLinks.size(); i++) {
            BOOST_REQUIRE(pblocktree->WriteRCTOutput(vLinks[i].second, vOutputs[i]));
            BOOST_REQUIRE(pblocktree->WriteRCTOutputLink(vLinks[i].first, vLinks[i].second));
        }
        ResetBlockFailureFlags(pindexB);
    }

    // Reconnecting B must repair the index and succeed the first time.
    {
        CValidationState state;
        BOOST_CHECK(ActivateBestChain(state, Params()));
        BOOST_CHECK_MESSAGE(state.IsValid(), FormatStateMessage(state));
    }
    {
        LOCK(cs_main);
        BOOST_CHECK(chainActive.Tip() == pindexB);
        BOOST_CHECK_EQUAL(chainActive.Tip()->nAnonOutputs, nAnonOutputsB);
        // And the index is consistent again: every RingCT output of B links to
        // the same index as before.
        for (const auto& link : vLinks) {
            int64_t nIndex = -1;
            BOOST_CHECK(pblocktree->ReadRCTOutputLink(link.first, nIndex));
            BOOST_CHECK_EQUAL(nIndex, link.second);
        }
    }

    SyncWithValidationInterfaceQueue();
    UnregisterValidationInterface(wallet.get());
}

// Issue #985: sends from CT and RingCT could fail with "min relay fee not met". The
// fee was worked out on a draft, then one blinded output's range proof was built
// again with parameters picked partly at random, and could come out bigger. Build
// many real, signed sends and check each fee covers the finished transaction.
BOOST_AUTO_TEST_CASE(blinded_send_fee_covers_final_size)
{
    RegisterValidationInterface(wallet.get());

    auto MineMempool = [&]() {
        std::vector<uint256> vtxid;
        mempool.queryHashes(vtxid);
        BOOST_REQUIRE(!vtxid.empty());
        std::vector<CMutableTransaction> vmtx;
        for (const uint256& txid : vtxid)
            vmtx.emplace_back(*mempool.get(txid));
        CreateAndProcessBlock(vmtx, coinbaseScript);
        for (int i = 0; i < 12; i++)
            CreateAndProcessBlock({}, coinbaseScript);
        SyncWithValidationInterfaceQueue();
        BOOST_REQUIRE_EQUAL(mempool.size(), 0U);
    };
    auto Recipient = [&](CAmount nAmount, bool fSubtractFee) {
        CTempRecipient r;
        r.nType = OUTPUT_RINGCT;
        r.SetAmount(nAmount);
        r.fSubtractFeeFromAmount = fSubtractFee;
        r.address = panonwallet->GetStealthChangeAddress();
        return r;
    };
    auto Commit = [&](CWalletTx& wtx) {
        CValidationState state;
        BOOST_REQUIRE_MESSAGE(wallet->CommitTransaction(wtx.tx, wtx.mapValue, wtx.vOrderForm, nullptr, g_connman.get(), state),
                              FormatStateMessage(state));
    };

    // Basecoin -> CT. The first call only arms the timer.
    int64_t nTime = GetTime();
    for (int i = 0; i < 2; i++) {
        nTime += 700;
        SetMockTime(nTime);
        wallet->AutoConvertToRingCT();
    }
    MineMempool();

    // Build a send at the lowest fee rate nodes relay, compare its fee with what its
    // finished size needs, then undo it.
    auto CountShort = [&](bool fAnon, bool fChange, int nSends) {
        int nShort = 0;
        for (int i = 0; i < nSends; i++) {
            const CAmount nBalance = fAnon ? panonwallet->GetAnonBalance() : panonwallet->GetBlindBalance();
            BOOST_REQUIRE(nBalance > 10 * COIN);
            // Round and arbitrary amounts: the parameters depend on trailing zeros.
            const CAmount nAmount = !fChange ? nBalance : i % 2 ? (1 + i % 5) * COIN : COIN + InsecureRandRange(5 * COIN);
            std::vector<CTempRecipient> vecSend{Recipient(nAmount, !fChange)};
            CWalletTx wtx(wallet.get(), nullptr);
            CTransactionRecord rtx;
            CCoinControl coinControl;
            coinControl.m_feerate = ::minRelayTxFee;
            CAmount nFee = 0;
            std::string sError;
            const bool fBuilt = fAnon ? panonwallet->AddAnonInputs(wtx, rtx, vecSend, true, 5, 32, 0, nFee, &coinControl, sError)
                                      : panonwallet->AddBlindedInputs(wtx, rtx, vecSend, true, 0, nFee, &coinControl, sError) == 0;
            BOOST_REQUIRE_MESSAGE(fBuilt, sError);
            if (nFee < ::minRelayTxFee.GetFee(GetVirtualTransactionSize(*wtx.tx)))
                nShort++;
            panonwallet->UnwindPendingTransaction(wtx.tx->GetHash());
            // That can't release RingCT inputs: the record doesn't name them.
            for (auto& record : panonwallet->mapRecords) {
                for (COutputRecord& out : record.second.vout)
                    out.MarkPendingSpend(false);
            }
        }
        return nShort;
    };
    BOOST_CHECK_EQUAL(CountShort(false /* CT */, true /* with change */, 40), 0);
    BOOST_CHECK_EQUAL(CountShort(false /* CT */, false /* no change */, 40), 0);

    // Leave at least two CT outputs of 1,000 VEIL or more: one paid to ourselves and the change.
    auto SplitCT = [&]() {
        CTempRecipient r;
        r.nType = OUTPUT_CT;
        r.SetAmount(1000 * COIN);
        r.address = panonwallet->GetStealthChangeAddress();
        std::vector<CTempRecipient> vecSend{r};
        CWalletTx wtx(wallet.get(), nullptr);
        CTransactionRecord rtx;
        CCoinControl coinControl;
        CAmount nFee = 0;
        std::string sError;
        BOOST_REQUIRE_MESSAGE(panonwallet->AddBlindedInputs(wtx, rtx, vecSend, true, 0, nFee, &coinControl, sError) == 0, sError);
        Commit(wtx);
        MineMempool();
    };
    // CT -> several RingCT outputs in two blocks, enough to pick ring members from.
    // A CT -> RingCT send puts its change in RingCT too, so each send needs a CT output
    // of its own, and the conversion above doesn't always leave two big enough. Make
    // sure of them with a CT send to ourselves first.
    SplitCT();
    for (int n = 0; n < 2; n++) {
        std::vector<CTempRecipient> vecSend;
        for (int i = 0; i < 10; i++)
            vecSend.push_back(Recipient(20 * COIN, false));
        CWalletTx wtx(wallet.get(), nullptr);
        CTransactionRecord rtx;
        CCoinControl coinControl;
        CAmount nFee = 0;
        std::string sError;
        BOOST_REQUIRE_MESSAGE(panonwallet->AddBlindedInputs(wtx, rtx, vecSend, true, 0, nFee, &coinControl, sError) == 0, sError);
        Commit(wtx);
        MineMempool();
    }
    BOOST_CHECK_EQUAL(CountShort(true /* RingCT */, true /* with change */, 40), 0);

    UnregisterValidationInterface(wallet.get());
}

// #987: after a RingCT send, the wallet's RingCT balance didn't account for all the
// spent inputs until the send confirmed and rescanringctwallet was run. The balance
// right after the send must already be right, and stay the same once the send
// confirms and after a rescan.
BOOST_AUTO_TEST_CASE(ringct_send_balance_right_without_rescan)
{
    RegisterValidationInterface(wallet.get());

    auto MineMempool = [&]() {
        std::vector<uint256> vtxid;
        mempool.queryHashes(vtxid);
        BOOST_REQUIRE(!vtxid.empty());
        std::vector<CMutableTransaction> vmtx;
        for (const uint256& txid : vtxid)
            vmtx.emplace_back(*mempool.get(txid));
        CreateAndProcessBlock(vmtx, coinbaseScript);
        for (int i = 0; i < 12; i++)
            CreateAndProcessBlock({}, coinbaseScript);
        SyncWithValidationInterfaceQueue();
        BOOST_REQUIRE_EQUAL(mempool.size(), 0U);
    };
    auto Recipient = [&](CAmount nAmount) {
        CTempRecipient r;
        r.nType = OUTPUT_RINGCT;
        r.SetAmount(nAmount);
        r.fSubtractFeeFromAmount = false;
        r.address = panonwallet->GetStealthChangeAddress();
        return r;
    };
    auto Commit = [&](CWalletTx& wtx) {
        CValidationState state;
        BOOST_REQUIRE_MESSAGE(wallet->CommitTransaction(wtx.tx, wtx.mapValue, wtx.vOrderForm, nullptr, g_connman.get(), state),
                              FormatStateMessage(state));
    };
    // Available RingCT balance plus the RingCT the wallet is still waiting to see
    // confirmed (here, the send's own outputs: change and the amount sent to itself).
    auto AnonBalance = [&]() {
        LOCK2(cs_main, wallet->cs_wallet);
        BalanceList bal;
        BOOST_REQUIRE(panonwallet->GetBalances(bal));
        return bal.nRingCT + bal.nRingCTUnconf;
    };

    // Basecoin -> CT -> several RingCT outputs, enough to pick ring members from.
    int64_t nTime = GetTime();
    for (int i = 0; i < 2; i++) {
        nTime += 700;
        SetMockTime(nTime);
        wallet->AutoConvertToRingCT();
    }
    MineMempool();
    // Leave at least two CT outputs of 1,000 VEIL or more: one paid to ourselves and the change.
    auto SplitCT = [&]() {
        CTempRecipient r;
        r.nType = OUTPUT_CT;
        r.SetAmount(1000 * COIN);
        r.address = panonwallet->GetStealthChangeAddress();
        std::vector<CTempRecipient> vecSend{r};
        CWalletTx wtx(wallet.get(), nullptr);
        CTransactionRecord rtx;
        CCoinControl coinControl;
        CAmount nFee = 0;
        std::string sError;
        BOOST_REQUIRE_MESSAGE(panonwallet->AddBlindedInputs(wtx, rtx, vecSend, true, 0, nFee, &coinControl, sError) == 0, sError);
        Commit(wtx);
        MineMempool();
    };
    // In two blocks, each from a CT output of its own, as in
    // blinded_send_fee_covers_final_size.
    SplitCT();
    for (int n = 0; n < 2; n++) {
        std::vector<CTempRecipient> vecSend;
        for (int i = 0; i < 10; i++)
            vecSend.push_back(Recipient(20 * COIN));
        CWalletTx wtx(wallet.get(), nullptr);
        CTransactionRecord rtx;
        CCoinControl coinControl;
        CAmount nFee = 0;
        std::string sError;
        BOOST_REQUIRE_MESSAGE(panonwallet->AddBlindedInputs(wtx, rtx, vecSend, true, 0, nFee, &coinControl, sError) == 0, sError);
        Commit(wtx);
        MineMempool();
    }

    const CAmount nBefore = AnonBalance();
    BOOST_REQUIRE(nBefore >= 200 * COIN);

    // A RingCT send that returns change.
    std::vector<CTempRecipient> vecSend{Recipient(15 * COIN)};
    CWalletTx wtx(wallet.get(), nullptr);
    CTransactionRecord rtx;
    CCoinControl coinControl;
    CAmount nFee = 0;
    std::string sError;
    BOOST_REQUIRE_MESSAGE(panonwallet->AddAnonInputs(wtx, rtx, vecSend, true, 5, 32, 0, nFee, &coinControl, sError), sError);
    Commit(wtx);
    SyncWithValidationInterfaceQueue();

    // Sent to our own address, so only the fee leaves the wallet.
    const CAmount nExpected = nBefore - nFee;
    BOOST_CHECK_EQUAL(AnonBalance(), nExpected);  // unconfirmed

    // Still in the mempool half an hour later: rescanringctwallet used to take
    // it for one that never made it, erase it and mark its inputs unspent, so
    // the next send picked them again and got keyimage-already-known (#986).
    {
        SetMockTime(GetTime() + 30 * 60);
        LOCK2(cs_main, wallet->cs_wallet);
        BOOST_REQUIRE(mempool.exists(wtx.GetHash()));
        panonwallet->RescanWallet();
        BOOST_CHECK(panonwallet->mapRecords.count(wtx.GetHash()));
    }
    BOOST_CHECK_EQUAL(AnonBalance(), nExpected);  // unconfirmed, after rescanringctwallet

    MineMempool();
    BOOST_CHECK_EQUAL(AnonBalance(), nExpected);  // confirmed

    // listtransactions and gettransaction (CWalletTx::GetAmounts): the fee of a
    // RingCT send was reported as 0 and its change as a receive (#760). Only the
    // 15 sent to ourselves is received here.
    {
        LOCK2(cs_main, wallet->cs_wallet);
        const CWalletTx* pwtx = wallet->GetWalletTx(wtx.GetHash());
        BOOST_REQUIRE(pwtx);
        std::list<COutputEntry> listReceived, listSent;
        CAmount nFeeListed = 0;
        pwtx->GetAmounts(listReceived, listSent, nFeeListed, ISMINE_ALL);
        BOOST_CHECK_EQUAL(nFeeListed, nFee);
        CAmount nReceived = 0;
        for (const COutputEntry& r : listReceived)
            nReceived += r.amount;
        BOOST_CHECK_EQUAL(nReceived, 15 * COIN);
    }

    // rescanringctwallet looks the wallet's transactions up in the transaction
    // index, on by default.
    g_txindex = MakeUnique<TxIndex>(1 << 20, true);
    g_txindex->Start();
    const int64_t nStart = GetTimeMillis();
    while (!g_txindex->BlockUntilSyncedToCurrentChain()) {
        BOOST_REQUIRE(nStart + 10 * 1000 > GetTimeMillis());
        UninterruptibleSleep(std::chrono::milliseconds{100});
    }
    {
        LOCK2(cs_main, wallet->cs_wallet);
        panonwallet->RescanWallet();
    }
    BOOST_CHECK_EQUAL(AnonBalance(), nExpected);  // after rescanringctwallet
    g_txindex->Stop();
    g_txindex.reset();

    // And with -txindex off. A confirmed transaction whose outputs are all spent
    // (the CT conversions here) can't be found in the coins database, so the
    // rescan used to take it for one that never confirmed and, 20 minutes after
    // it was received, erase it and mark its inputs unspent.
    SetMockTime(GetTime() + 60 * 60);
    size_t nRecords;
    {
        LOCK2(cs_main, wallet->cs_wallet);
        nRecords = panonwallet->mapRecords.size();
        panonwallet->RescanWallet();
        BOOST_CHECK_EQUAL(panonwallet->mapRecords.size(), nRecords);
    }
    BOOST_CHECK_EQUAL(AnonBalance(), nExpected);  // after rescanringctwallet, no txindex
    SetMockTime(0);

    UnregisterValidationInterface(wallet.get());
}

// #1054: one conversion spends the outputs of one basecoin address only, so it
// doesn't show that the wallet's addresses belong together.
BOOST_AUTO_TEST_CASE(autoconvert_one_address_per_conversion)
{
    RegisterValidationInterface(wallet.get());

    // A second address in the wallet, paid from one of the coinbases (address A).
    CKey keyB;
    keyB.MakeNewKey(true);
    {
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->AddKeyPubKey(keyB, keyB.GetPubKey()));
    }
    const CScript scriptB = GetScriptForDestination(keyB.GetPubKey().GetID());
    CMutableTransaction txToB = BuildForeignSpend(m_coinbase_txns[0]);
    {
        // Same spend, but paying B. Re-sign for the new output.
        int nOut = -1;
        CAmount nValue = 0;
        BOOST_REQUIRE(FindMinerOutput(m_coinbase_txns[0], nOut, nValue));
        ((CTxOutStandard*)txToB.vpout[0].get())->scriptPubKey = scriptB;
        std::vector<unsigned char> vchSig;
        std::vector<uint8_t> vchAmount(8);
        memcpy(vchAmount.data(), &nValue, 8);
        uint256 hash = SignatureHash(coinbaseScript, txToB, 0, SIGHASH_ALL, vchAmount, SigVersion::BASE);
        BOOST_REQUIRE(coinbaseKey.Sign(hash, vchSig));
        vchSig.push_back((unsigned char)SIGHASH_ALL);
        txToB.vin[0].scriptSig = CScript() << vchSig;
    }
    CreateAndProcessBlock({txToB}, coinbaseScript);
    for (int i = 0; i < 13; i++)
        CreateAndProcessBlock({}, coinbaseScript);
    SyncWithValidationInterfaceQueue();
    const COutPoint outB(txToB.GetHash(), 0);
    {
        LOCK2(cs_main, wallet->cs_wallet);
        BOOST_REQUIRE(wallet->mapWallet.count(outB.hash));
    }

    // Convert: the first call only arms the timer.
    const int64_t nStart = GetTime();
    SetMockTime(nStart);
    wallet->AutoConvertToRingCT();
    SetMockTime(nStart + 700);
    wallet->AutoConvertToRingCT();

    std::vector<uint256> vtxid;
    mempool.queryHashes(vtxid);
    BOOST_REQUIRE_EQUAL(vtxid.size(), 1U);
    const CTransactionRef tx = mempool.get(vtxid[0]);
    BOOST_REQUIRE(tx);

    // Every input pays the same script: B's output and A's coinbases are never spent together.
    std::set<CScript> setScripts;
    {
        LOCK2(cs_main, wallet->cs_wallet);
        for (const CTxIn& in : tx->vin) {
            auto it = wallet->mapWallet.find(in.prevout.hash);
            BOOST_REQUIRE(it != wallet->mapWallet.end());
            setScripts.insert(*it->second.tx->vpout[in.prevout.n]->GetPScriptPubKey());
        }
    }
    BOOST_CHECK_EQUAL(setScripts.size(), 1U);
    BOOST_TEST_MESSAGE("conversion inputs: " << tx->vin.size() << ", from " << (*setScripts.begin() == scriptB ? "B" : "A"));

    SyncWithValidationInterfaceQueue();
    UnregisterValidationInterface(wallet.get());
}

BOOST_AUTO_TEST_SUITE_END()
