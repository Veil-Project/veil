// Copyright (c) 2012-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/wallet.h>

#include <fstream>
#include <memory>
#include <set>
#include <stdint.h>
#include <utility>
#include <vector>

#include <consensus/validation.h>
#include <rpc/server.h>
#include <veil/ringct/rpcanonwallet.h>
#include <boost/algorithm/string.hpp>
#include <sstream>
#include <regex>
#include <wallet/rpcwallet.h>
#include <fs.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <rpc/client.h>
#include <test/test_veil.h>
#include <validation.h>
#include <wallet/coincontrol.h>
#include <key_io.h>
#include <veil/dandelioninventory.h>
#include <wallet/test/wallet_test_fixture.h>
#include <veil/ringct/transactionrecord.h>
#include <interfaces/wallet.h>
#include <veil/ringct/anonwallet.h>
#include <veil/zerocoin/zwallet.h>

#include <boost/test/unit_test.hpp>
#include <univalue.h>

extern UniValue importmulti(const JSONRPCRequest& request);
extern UniValue dumpwallet(const JSONRPCRequest& request);
extern UniValue importwallet(const JSONRPCRequest& request);
extern UniValue sendtoaddress(const JSONRPCRequest& request);
extern UniValue exporttransactions(const JSONRPCRequest& request);

BOOST_FIXTURE_TEST_SUITE(wallet_tests, WalletTestingSetup)

static void AddKey(CWallet& wallet, const CKey& key)
{
    LOCK(wallet.cs_wallet);
    wallet.AddKeyPubKey(key, key.GetPubKey());
}

BOOST_FIXTURE_TEST_CASE(rescan, TestChain100Setup)
{
    // Cap last block file size, and mine new block in a new block file.
    CBlockIndex* const nullBlock = nullptr;
    CBlockIndex* oldTip = chainActive.Tip();
    GetBlockFileInfo(oldTip->GetBlockPos().nFile)->nSize = MAX_BLOCKFILE_SIZE;
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    CBlockIndex* newTip = chainActive.Tip();

    LOCK(cs_main);

    // Verify ScanForWalletTransactions picks up transactions in both the old
    // and new block files.
    {
        auto wallet = MakeVeilTestWallet();
        AddKey(*wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet.get());
        reserver.reserve();
        BOOST_CHECK_EQUAL(nullBlock, wallet->ScanForWalletTransactions(oldTip, nullptr, reserver));
        BOOST_CHECK_EQUAL(wallet->GetImmatureBalance(), 100 * COIN);
    }

    // Prune the older block file.
    PruneOneBlockFile(oldTip->GetBlockPos().nFile);
    UnlinkPrunedFiles({oldTip->GetBlockPos().nFile});

    // Verify ScanForWalletTransactions only picks transactions in the new block
    // file.
    {
        auto wallet = MakeVeilTestWallet();
        AddKey(*wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet.get());
        reserver.reserve();
        BOOST_CHECK_EQUAL(oldTip, wallet->ScanForWalletTransactions(oldTip, nullptr, reserver));
        BOOST_CHECK_EQUAL(wallet->GetImmatureBalance(), 50 * COIN);
    }

    // Verify importmulti RPC returns failure for a key whose creation time is
    // before the missing block, and success for a key whose creation time is
    // after.
    {
        std::shared_ptr<CWallet> wallet = MakeVeilTestWallet();
        AddWallet(wallet);
        UniValue keys;
        keys.setArray();
        UniValue key;
        key.setObject();
        key.pushKV("scriptPubKey", HexStr(GetScriptForRawPubKey(coinbaseKey.GetPubKey())));
        key.pushKV("timestamp", 0);
        key.pushKV("internal", UniValue(true));
        keys.push_back(key);
        key.clear();
        key.setObject();
        CKey futureKey;
        futureKey.MakeNewKey(true);
        key.pushKV("scriptPubKey", HexStr(GetScriptForRawPubKey(futureKey.GetPubKey())));
        key.pushKV("timestamp", newTip->GetBlockTimeMax() + TIMESTAMP_WINDOW + 1);
        key.pushKV("internal", UniValue(true));
        keys.push_back(key);
        JSONRPCRequest request;
        request.params.setArray();
        request.params.push_back(keys);

        UniValue response = importmulti(request);
        BOOST_CHECK_EQUAL(response.write(),
            strprintf("[{\"success\":false,\"error\":{\"code\":-1,\"message\":\"Rescan failed for key with creation "
                      "timestamp %d. There was an error reading a block from time %d, which is after or within %d "
                      "seconds of key creation, and could contain transactions pertaining to the key. As a result, "
                      "transactions and coins using this key may not appear in the wallet. This error could be caused "
                      "by pruning or data corruption (see veil debug log for details) and could be dealt with by "
                      "downloading and rescanning the relevant blocks (see -reindex and -rescan "
                      "options).\"}},{\"success\":true}]",
                              0, oldTip->GetBlockTimeMax(), TIMESTAMP_WINDOW));
        RemoveWallet(wallet);
    }
}

// Verify importwallet RPC starts rescan at earliest block with timestamp
// greater or equal than key birthday. Previously there was a bug where
// importwallet RPC would start the scan at the latest block with timestamp less
// than or equal to key birthday.
BOOST_FIXTURE_TEST_CASE(importwallet_rescan, TestChain100Setup)
{
    // Create two blocks with same timestamp to verify that importwallet rescan
    // will pick up both blocks, not just the first.
    const int64_t BLOCK_TIME = chainActive.Tip()->GetBlockTimeMax() + 5;
    SetMockTime(BLOCK_TIME);
    m_coinbase_txns.emplace_back(CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
    m_coinbase_txns.emplace_back(CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);

    // Set key birthday to block time increased by the timestamp window, so
    // rescan will start at the block time.
    const int64_t KEY_TIME = BLOCK_TIME + TIMESTAMP_WINDOW;
    SetMockTime(KEY_TIME);
    m_coinbase_txns.emplace_back(CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);

    LOCK(cs_main);

    std::string backup_file = (SetDataDir("importwallet_rescan") / "wallet.backup").string();

    // Import key into wallet and call dumpwallet to create backup file.
    {
        std::shared_ptr<CWallet> wallet = MakeVeilTestWallet();
        LOCK(wallet->cs_wallet);
        wallet->mapKeyMetadata[coinbaseKey.GetPubKey().GetID()].nCreateTime = KEY_TIME;
        wallet->AddKeyPubKey(coinbaseKey, coinbaseKey.GetPubKey());

        JSONRPCRequest request;
        request.params.setArray();
        request.params.push_back(backup_file);
        AddWallet(wallet);
        ::dumpwallet(request);
        RemoveWallet(wallet);
    }

    // Call importwallet RPC and verify all blocks with timestamps >= BLOCK_TIME
    // were scanned, and no prior blocks were scanned.
    {
        std::shared_ptr<CWallet> wallet = MakeVeilTestWallet();

        JSONRPCRequest request;
        request.params.setArray();
        request.params.push_back(backup_file);
        AddWallet(wallet);
        ::importwallet(request);
        RemoveWallet(wallet);

        LOCK(wallet->cs_wallet);
        BOOST_CHECK_EQUAL(wallet->mapWallet.size(), 3U);
        // TestChain100Setup mines CoinbaseMaturity() blocks (10 on Veil's regtest,
        // not Bitcoin's 100), and this test adds 3 more.
        const size_t nSetupBlocks = Params().CoinbaseMaturity();
        BOOST_CHECK_EQUAL(m_coinbase_txns.size(), nSetupBlocks + 3);
        for (size_t i = 0; i < m_coinbase_txns.size(); ++i) {
            bool found = wallet->GetWalletTx(m_coinbase_txns[i]->GetHash());
            bool expected = i >= nSetupBlocks;
            BOOST_CHECK_EQUAL(found, expected);
        }
    }

    SetMockTime(0);
}

// Check that GetImmatureCredit() returns a newly calculated value instead of
// the cached value after a MarkDirty() call.
//
// This is a regression test written to verify a bugfix for the immature credit
// function. Similar tests probably should be written for the other credit and
// debit functions.
BOOST_FIXTURE_TEST_CASE(coin_mark_dirty_immature_credit, TestChain100Setup)
{
    CWallet wallet("dummy", WalletDatabase::CreateDummy());
    CWalletTx wtx(&wallet, m_coinbase_txns.back());
    LOCK2(cs_main, wallet.cs_wallet);
    wtx.hashBlock = chainActive.Tip()->GetBlockHash();
    wtx.nIndex = 0;

    // Call GetImmatureCredit() once before adding the key to the wallet to
    // cache the current immature credit amount, which is 0.
    BOOST_CHECK_EQUAL(wtx.GetImmatureCredit(), 0);

    // Invalidate the cached value, add the key, and make sure a new immature
    // credit amount is calculated.
    wtx.MarkDirty();
    wallet.AddKeyPubKey(coinbaseKey, coinbaseKey.GetPubKey());
    BOOST_CHECK_EQUAL(wtx.GetImmatureCredit(), 50*COIN);
}

static int64_t AddTx(CWallet& wallet, uint32_t lockTime, int64_t mockTime, int64_t blockTime)
{
    CMutableTransaction tx;
    tx.nLockTime = lockTime;
    SetMockTime(mockTime);
    CBlockIndex* block = nullptr;
    if (blockTime > 0) {
        LOCK(cs_mapblockindex);
        auto inserted = mapBlockIndex.emplace(GetRandHash(), new CBlockIndex);
        assert(inserted.second);
        const uint256& hash = inserted.first->first;
        block = inserted.first->second;
        block->nTime = blockTime;
        block->phashBlock = &hash;
    }

    CWalletTx wtx(&wallet, MakeTransactionRef(tx));
    if (block) {
        wtx.SetMerkleBranch(block, 0);
    }
    {
        LOCK(cs_main);
        wallet.AddToWallet(wtx);
    }
    LOCK(wallet.cs_wallet);
    return wallet.mapWallet.at(wtx.GetHash()).nTimeSmart;
}

// Simple test to verify assignment of CWalletTx::nSmartTime value. Could be
// expanded to cover more corner cases of smart time logic.
BOOST_AUTO_TEST_CASE(ComputeTimeSmart)
{
    // New transaction should use clock time if lower than block time.
    BOOST_CHECK_EQUAL(AddTx(m_wallet, 1, 100, 120), 100);

    // Test that updating existing transaction does not change smart time.
    BOOST_CHECK_EQUAL(AddTx(m_wallet, 1, 200, 220), 100);

    // New transaction should use clock time if there's no block time.
    BOOST_CHECK_EQUAL(AddTx(m_wallet, 2, 300, 0), 300);

    // New transaction should use block time if lower than clock time.
    BOOST_CHECK_EQUAL(AddTx(m_wallet, 3, 420, 400), 400);

    // New transaction should use latest entry time if higher than
    // min(block time, clock time).
    BOOST_CHECK_EQUAL(AddTx(m_wallet, 4, 500, 390), 400);

    // If there are future entries, new transaction should use time of the
    // newest entry that is no more than 300 seconds ahead of the clock time.
    BOOST_CHECK_EQUAL(AddTx(m_wallet, 5, 50, 600), 300);

    // Reset mock time for other tests.
    SetMockTime(0);
}

// #1074: a transaction found by a rescan is dated by its block, not by the
// wallet's newest entry (the day of the rescan).
BOOST_AUTO_TEST_CASE(ComputeTimeSmart_rescanned_old_block)
{
    const int64_t nYear = 365 * 24 * 60 * 60;
    const int64_t nNow = 1800000000;

    // The wallet's newest transaction, received live a minute ago.
    BOOST_CHECK_EQUAL(AddTx(m_wallet, 10, nNow - 60, nNow - 50), nNow - 60);

    // A transaction from a recent block keeps the live ordering rule: not
    // before the wallet's newest entry.
    BOOST_CHECK_EQUAL(AddTx(m_wallet, 12, nNow, nNow - 70), nNow - 60);

    // A rescan now finds one mined four years ago: dated by its block.
    BOOST_CHECK_EQUAL(AddTx(m_wallet, 11, nNow, nNow - 4 * nYear), nNow - 4 * nYear);

    SetMockTime(0);
}

// #1074: a date given by a rescan before the fix is repaired when the
// transaction's block is seen again.
BOOST_AUTO_TEST_CASE(ComputeTimeSmart_repairs_rescanned_date)
{
    const int64_t nNow = 1800000000;
    const int64_t nBlockTime = nNow - 4 * 365 * 24 * 60 * 60;

    CMutableTransaction mtx;
    mtx.nLockTime = 20;
    CBlockIndex* block;
    {
        LOCK(cs_mapblockindex);
        auto inserted = mapBlockIndex.emplace(GetRandHash(), new CBlockIndex);
        block = inserted.first->second;
        block->nTime = nBlockTime;
        block->phashBlock = &inserted.first->first;
    }
    CWalletTx wtx(&m_wallet, MakeTransactionRef(mtx));
    wtx.SetMerkleBranch(block, 0);
    SetMockTime(nNow);
    {
        LOCK(cs_main);
        BOOST_REQUIRE(m_wallet.AddToWallet(wtx));
    }
    {
        // As stored by an older version: dated the day of the rescan.
        LOCK(m_wallet.cs_wallet);
        m_wallet.mapWallet.at(wtx.GetHash()).nTimeSmart = nNow;
    }
    {
        LOCK(cs_main);
        BOOST_REQUIRE(m_wallet.AddToWallet(wtx));
    }
    LOCK(m_wallet.cs_wallet);
    BOOST_CHECK_EQUAL(m_wallet.mapWallet.at(wtx.GetHash()).nTimeSmart, nBlockTime);
    SetMockTime(0);
}

// #1041: exporttransactions left out the end date's own transactions and
// stopped at the first transaction after the end date, though the wallet keeps
// transactions in the order it added them, not by date. A rescan adds old ones
// last, so a watch-only export could come out empty.
BOOST_AUTO_TEST_CASE(exporttransactions_date_range_and_watchonly)
{
    std::shared_ptr<CWallet> wallet = MakeVeilTestWallet("export-test");
    AddWallet(wallet);

    const CScript watched = GetScriptForDestination(CKeyID(uint160(ParseHex("0102030405060708090a0b0c0d0e0f1011121314"))));
    {
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->AddWatchOnly(watched, 0));
    }

    // Added in this order (the last like a rescan's find), unconfirmed, so each
    // is dated by when it was added.
    const std::vector<std::pair<uint32_t, int64_t>> txs{
        {1, ISO8601Date_FromString("2020-03-10:12:00")},
        {2, ISO8601Date_FromString("2020-06-15:08:00")}, // on the end date
        {3, ISO8601Date_FromString("2021-01-05:00:00")}, // after it
        {4, ISO8601Date_FromString("2020-01-05:00:00")}, // added last
    };
    for (const auto& t : txs) {
        CMutableTransaction mtx;
        mtx.nLockTime = t.first;
        mtx.vpout.push_back(MAKE_OUTPUT<CTxOutStandard>(COIN, watched));
        SetMockTime(t.second);
        LOCK2(cs_main, wallet->cs_wallet);
        BOOST_REQUIRE(wallet->AddToWallet(CWalletTx(wallet.get(), MakeTransactionRef(mtx))));
    }
    SetMockTime(0);

    const fs::path file = GetDataDir() / "export-test.csv";
    auto Export = [&](const std::vector<std::string>& args) {
        JSONRPCRequest request;
        request.URI = "/wallet/export-test";
        request.params = RPCConvertValues("exporttransactions", args);
        exporttransactions(request);
        std::ifstream f(file.string());
        int nLines = 0;
        std::string line;
        while (std::getline(f, line))
            nLines++;
        return nLines - 1; // the header
    };

    const std::string path = file.string();
    BOOST_CHECK_EQUAL(Export({"*", path, "2020-01-01", "2020-06-15", "", "true"}), 3);
    BOOST_CHECK_EQUAL(Export({"*", path, "2020-03-10", "2020-03-10", "", "true"}), 1);
    BOOST_CHECK_EQUAL(Export({"*", path, "", "", "", "true"}), 4);
    // Watch-only transactions only with include_watchonly.
    BOOST_CHECK_EQUAL(Export({"*", path, "", "", "", "false"}), 0);
    BOOST_CHECK_EQUAL(Export({"*", path}), 0);
    BOOST_CHECK_THROW(Export({"*", path, "2020-06-16", "2020-06-15", "", "true"}), UniValue);

    RemoveWallet(wallet);
}

// #768: walletpassphrase's timeout is optional when unlocking for staking only
// (the maximum), still required to unlock fully, and Bitcoin Core's
// walletpassphrase "passphrase" timeout form unlocks fully.
BOOST_AUTO_TEST_CASE(walletpassphrase_args)
{
    const int64_t nMax = 100000000;
    auto Parse = [](const std::vector<std::string>& args, bool& fStaking, int64_t& nTime, std::string& error) {
        return ParseWalletPassphraseArgs(RPCConvertValues("walletpassphrase", args), fStaking, nTime, error);
    };
    bool fStaking;
    int64_t nTime;
    std::string error;

    BOOST_CHECK(Parse({"pass", "true"}, fStaking, nTime, error));
    BOOST_CHECK(fStaking);
    BOOST_CHECK_EQUAL(nTime, nMax);

    BOOST_CHECK(Parse({"pass", "true", "600"}, fStaking, nTime, error));
    BOOST_CHECK(fStaking);
    BOOST_CHECK_EQUAL(nTime, 600);

    BOOST_CHECK(Parse({"pass", "false", "60"}, fStaking, nTime, error));
    BOOST_CHECK(!fStaking);
    BOOST_CHECK_EQUAL(nTime, 60);

    BOOST_CHECK(Parse({"pass", "false", "0"}, fStaking, nTime, error));
    BOOST_CHECK_EQUAL(nTime, nMax);

    BOOST_CHECK(!Parse({"pass", "false"}, fStaking, nTime, error));
    BOOST_CHECK(error.find("timeout is required") != std::string::npos);

    BOOST_CHECK(Parse({"pass", "60"}, fStaking, nTime, error));
    BOOST_CHECK(!fStaking);
    BOOST_CHECK_EQUAL(nTime, 60);

    BOOST_CHECK(!Parse({"pass", "true", "-1"}, fStaking, nTime, error));
    BOOST_CHECK(!Parse({"pass", "60", "60"}, fStaking, nTime, error));
    BOOST_CHECK(!Parse({"pass"}, fStaking, nTime, error));
}

// The RPC client converts some arguments typed on the command line (and in the GUI
// console) from text to JSON, by position, from a hand-written table. It had drifted:
// sendtypeto's outputs, every ringsize and inputs_per_tx, useDandelion (#725) and
// include_watchonly (#1041) arrived as strings, so those calls failed or ignored the
// argument; and some server tables named fewer arguments than the commands take,
// which broke -named calls. Check the table against every registered command: each
// entry names the command's argument at that position, and every argument whose help
// gives a non-string type has an entry.
BOOST_AUTO_TEST_CASE(rpc_cli_conversion_table_matches_commands)
{
    RegisterHDWalletRPCCommands(tableRPC);
    std::shared_ptr<CWallet> wallet = MakeVeilTestWallet("rpc-help", WalletDatabase::CreateMock(), true /* fLoad */);
    AddWallet(wallet);

    std::set<std::pair<std::string, int>> setConverted;
    for (const RPCConvertParamInfo& p : GetRPCConvertParams()) {
        setConverted.emplace(p.method, p.idx);
        const CRPCCommand* pcmd = tableRPC[p.method];
        if (!pcmd)
            continue; // a command that no longer exists; harmless
        BOOST_CHECK_MESSAGE(p.idx < (int)pcmd->argNames.size(),
            p.method << ": the client converts argument " << p.idx << " (" << p.name << "), but the server table names only " << pcmd->argNames.size());
        if (p.idx < (int)pcmd->argNames.size()) {
            std::vector<std::string> vNames;
            boost::split(vNames, pcmd->argNames[p.idx], boost::is_any_of("|"));
            BOOST_CHECK_MESSAGE(std::find(vNames.begin(), vNames.end(), p.name) != vNames.end(),
                p.method << ": argument " << p.idx << " is '" << pcmd->argNames[p.idx] << "' on the server but '" << p.name << "' in the client table");
        }
    }

    // "N. name (type, ..." lines of a command's help, after "Arguments:".
    const std::regex reArg(R"re(^\s*(\d+)\.\s+"?([A-Za-z0-9_\-]+)"?\s+\(([^,)]*))re");
    const std::regex reNonString(R"re(\b(numeric|bool|boolean|int|integer|number|json|array|object)\b)re", std::regex::icase);
    int nChecked = 0;
    for (const std::string& strMethod : tableRPC.listCommands()) {
        const CRPCCommand* pcmd = tableRPC[strMethod];
        JSONRPCRequest request;
        request.strMethod = strMethod;
        request.fHelp = true;
        request.params = UniValue(UniValue::VARR);
        request.URI = "/wallet/rpc-help";
        std::string strHelp;
        try {
            pcmd->actor(request);
        } catch (const std::exception& e) {
            strHelp = e.what();
        } catch (...) {
        }
        const size_t nArgs = strHelp.find("Arguments:");
        if (nArgs == std::string::npos)
            continue;
        std::string strArgs = strHelp.substr(nArgs);
        for (const char* end : {"\nResult", "\nExamples", "\nNote"}) {
            const size_t n = strArgs.find(end);
            if (n != std::string::npos)
                strArgs = strArgs.substr(0, n);
        }
        std::istringstream lines(strArgs);
        std::string line;
        while (std::getline(lines, line)) {
            std::smatch m;
            if (!std::regex_search(line, m, reArg))
                continue;
            const std::string strType = m[3];
            if (strType.find("string") != std::string::npos || !std::regex_search(strType, reNonString))
                continue;
            const int idx = std::stoi(m[1]) - 1;
            nChecked++;
            BOOST_CHECK_MESSAGE(setConverted.count({strMethod, idx}),
                strMethod << ": argument " << idx << " (" << m[2] << ", " << strType << ") is not converted from the command line");
        }
    }
    BOOST_CHECK(nChecked > 50); // the help was really parsed

    RemoveWallet(wallet);
}

BOOST_AUTO_TEST_CASE(LoadReceiveRequests)
{
    CTxDestination dest = CKeyID();
    LOCK(m_wallet.cs_wallet);
    m_wallet.AddDestData(dest, "misc", "val_misc");
    m_wallet.AddDestData(dest, "rr0", "val_rr0");
    m_wallet.AddDestData(dest, "rr1", "val_rr1");

    auto values = m_wallet.GetDestValues("rr");
    BOOST_CHECK_EQUAL(values.size(), 2U);
    BOOST_CHECK_EQUAL(values[0], "val_rr0");
    BOOST_CHECK_EQUAL(values[1], "val_rr1");
}

class ListCoinsTestingSetup : public TestChain100Setup
{
public:
    ListCoinsTestingSetup()
    {
        CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
        wallet = MakeVeilTestWallet("mock", WalletDatabase::CreateMock(), true /* fLoad */);
        AddKey(*wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet.get());
        reserver.reserve();
        wallet->ScanForWalletTransactions(chainActive.Genesis(), nullptr, reserver);
    }

    ~ListCoinsTestingSetup()
    {
        wallet.reset();
    }

    CWalletTx& AddTx(CRecipient recipient)
    {
        CTransactionRef tx;
        CReserveKey reservekey(wallet.get());
        CAmount fee;
        int changePos = -1;
        std::string error;
        CCoinControl dummy;
        BOOST_CHECK(wallet->CreateTransaction({recipient}, tx, reservekey, fee, changePos, error, dummy));
        CValidationState state;
        BOOST_CHECK_MESSAGE(wallet->CommitTransaction(tx, {}, {}, &reservekey, nullptr, state),
                            "CommitTransaction failed: " << FormatStateMessage(state) << " / " << error);
        CMutableTransaction blocktx;
        {
            LOCK(wallet->cs_wallet);
            blocktx = CMutableTransaction(*wallet->mapWallet.at(tx->GetHash()).tx);
        }
        CreateAndProcessBlock({CMutableTransaction(blocktx)}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
        LOCK(wallet->cs_wallet);
        auto it = wallet->mapWallet.find(tx->GetHash());
        BOOST_CHECK(it != wallet->mapWallet.end());
        it->second.SetMerkleBranch(chainActive.Tip(), 1);
        return it->second;
    }

    std::shared_ptr<CWallet> wallet;
};

// #725: sendtoaddress with useDandelion put the transaction into Dandelion's stem
// phase only after CommitTransaction had queued it for every peer, so a peer's
// announcement round could go out first and broadcast it in the open. It must
// already be in the stem phase when the wallet commits it.
BOOST_FIXTURE_TEST_CASE(sendtoaddress_dandelion_stem_before_commit, ListCoinsTestingSetup)
{
    AddWallet(wallet);
    bool fSeen = false;
    bool fInStemAtCommit = false;
    auto conn = wallet->NotifyTransactionChanged.connect([&](CWallet*, const uint256& hash, ChangeType status) {
        if (status != CT_NEW)
            return;
        LOCK(veil::dandelion.cs);
        fSeen = true;
        fInStemAtCommit = veil::dandelion.IsInStemPhase(hash);
    });

    JSONRPCRequest request;
    request.URI = "/wallet/mock";
    request.strMethod = "sendtoaddress";
    request.params.setArray();
    request.params.push_back(EncodeDestination(CKeyID(uint160(ParseHex("0102030405060708090a0b0c0d0e0f1011121314")))));
    request.params.push_back("1");
    for (int i = 2; i < 8; i++)
        request.params.push_back(NullUniValue);
    UniValue useDandelion(UniValue::VBOOL);
    useDandelion.setBool(true);
    request.params.push_back(useDandelion);
    UniValue result;
    try {
        result = sendtoaddress(request);
    } catch (const UniValue& e) {
        BOOST_FAIL("sendtoaddress failed: " + e.write());
    }
    const uint256 txid = ParseHashV(result, "txid");

    conn.disconnect();
    RemoveWallet(wallet);
    LOCK(veil::dandelion.cs);
    BOOST_CHECK(fSeen);
    BOOST_CHECK(fInStemAtCommit);
    BOOST_CHECK(veil::dandelion.IsInStemPhase(txid));
    veil::dandelion.MarkSent(txid);
}

BOOST_FIXTURE_TEST_CASE(ListCoins, ListCoinsTestingSetup)
{
    std::string coinbaseAddress = coinbaseKey.GetPubKey().GetID().ToString();

    // Confirm ListCoins initially returns 1 coin grouped under coinbaseKey
    // address.
    auto list = wallet->ListCoins();
    BOOST_CHECK_EQUAL(list.size(), 1U);
    BOOST_CHECK_EQUAL(boost::get<CKeyID>(list.begin()->first).ToString(), coinbaseAddress);
    BOOST_CHECK_EQUAL(list.begin()->second.size(), 1U);

    // Check initial balance from one mature coinbase transaction: the first one,
    // since TestChain100Setup mines exactly CoinbaseMaturity() blocks. Its value
    // comes from Veil's reward schedule (on regtest block 1 also carries the
    // premine), so add up what it pays to coinbaseKey instead of assuming
    // Bitcoin's 50 coins.
    CAmount nMatureCoinbase = 0;
    const CScript coinbaseScript = GetScriptForRawPubKey(coinbaseKey.GetPubKey());
    for (const auto& pout : m_coinbase_txns.front()->vpout) {
        CScript script;
        if (pout->IsStandardOutput() && pout->GetScriptPubKey(script) && script == coinbaseScript)
            nMatureCoinbase += pout->GetValue();
    }
    BOOST_CHECK(nMatureCoinbase > 0);
    BOOST_CHECK_EQUAL(nMatureCoinbase, wallet->GetAvailableBalance());

    // Add a transaction creating a change address, and confirm ListCoins still
    // returns the coin associated with the change address underneath the
    // coinbaseKey pubkey, even though the change address has a different
    // pubkey.
    // Pay a fresh key the wallet doesn't own. Bitcoin's test pays an empty
    // pay-to-pubkey script, which Veil's regtest rejects as non-standard.
    CKey externalKey;
    externalKey.MakeNewKey(true);
    AddTx(CRecipient{GetScriptForDestination(externalKey.GetPubKey().GetID()), 1 * COIN, false /* subtract fee */});
    list = wallet->ListCoins();
    BOOST_CHECK_EQUAL(list.size(), 1U);
    BOOST_CHECK_EQUAL(boost::get<CKeyID>(list.begin()->first).ToString(), coinbaseAddress);
    BOOST_CHECK_EQUAL(list.begin()->second.size(), 2U);

    // Lock both coins. Confirm number of available coins drops to 0.
    {
        LOCK2(cs_main, wallet->cs_wallet);
        std::vector<COutput> available;
        wallet->AvailableCoins(available);
        BOOST_CHECK_EQUAL(available.size(), 2U);
    }
    for (const auto& group : list) {
        for (const auto& coin : group.second) {
            LOCK(wallet->cs_wallet);
            wallet->LockCoin(COutPoint(coin.tx->GetHash(), coin.i));
        }
    }
    {
        LOCK2(cs_main, wallet->cs_wallet);
        std::vector<COutput> available;
        wallet->AvailableCoins(available);
        BOOST_CHECK_EQUAL(available.size(), 0U);
    }
    // Confirm ListCoins still returns same result as before, despite coins
    // being locked.
    list = wallet->ListCoins();
    BOOST_CHECK_EQUAL(list.size(), 1U);
    BOOST_CHECK_EQUAL(boost::get<CKeyID>(list.begin()->first).ToString(), coinbaseAddress);
    BOOST_CHECK_EQUAL(list.begin()->second.size(), 2U);
}

BOOST_FIXTURE_TEST_CASE(wallet_disableprivkeys, TestChain100Setup)
{
    std::shared_ptr<CWallet> wallet = std::make_shared<CWallet>("dummy", WalletDatabase::CreateDummy());
    wallet->SetWalletFlag(WALLET_FLAG_DISABLE_PRIVATE_KEYS);
    BOOST_CHECK(!wallet->TopUpKeyPool(1000));
    CPubKey pubkey;
    BOOST_CHECK(!wallet->GetKeyFromPool(pubkey, false));
}

// Issue #665: the "Sent to" address shown for a transaction must be the address
// of the output it describes. interfaces::WalletTx::txout_address is indexed by
// the record's output (rtx.vout) for transactions with an anon wallet record,
// and by the transaction's output (vpout) otherwise; see qt/transactionrecord.cpp.
BOOST_FIXTURE_TEST_CASE(wallet_tx_addresses_line_up_with_outputs, TestChain100Setup)
{
    std::shared_ptr<CWallet> wallet = MakeVeilTestWallet();
    std::unique_ptr<interfaces::Wallet> iwallet = interfaces::MakeWallet(wallet);

    CKey ourKey, theirKey;
    ourKey.MakeNewKey(true);
    theirKey.MakeNewKey(true);
    {
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->AddKeyPubKey(ourKey, ourKey.GetPubKey()));
    }
    const CTxDestination ours = ourKey.GetPubKey().GetID();
    const CTxDestination theirs = theirKey.GetPubKey().GetID();

    // A basecoin transaction: someone else's output, an output with no address,
    // then ours. One address per output, in output order.
    {
        CMutableTransaction mtx;
        mtx.vin.resize(1);
        mtx.vin[0].prevout = COutPoint(InsecureRand256(), 0);
        mtx.vpout.push_back(MAKE_OUTPUT<CTxOutStandard>(1 * COIN, GetScriptForDestination(theirs)));
        mtx.vpout.push_back(MAKE_OUTPUT<CTxOutStandard>(0, CScript() << OP_RETURN << std::vector<unsigned char>(4, 0x42)));
        mtx.vpout.push_back(MAKE_OUTPUT<CTxOutStandard>(2 * COIN, GetScriptForDestination(ours)));
        CTransactionRef tx = MakeTransactionRef(mtx);
        BOOST_REQUIRE(wallet->AddToWallet(CWalletTx(wallet.get(), tx)));

        interfaces::WalletTx wtx = iwallet->getWalletTx(tx->GetHash());
        BOOST_REQUIRE(!wtx.has_rtx);
        BOOST_REQUIRE_EQUAL(wtx.txout_address.size(), tx->vpout.size());
        BOOST_CHECK(wtx.txout_address[0] == theirs);
        BOOST_CHECK(boost::get<CNoDestination>(&wtx.txout_address[1]) != nullptr);
        BOOST_CHECK(wtx.txout_address[2] == ours);
        BOOST_REQUIRE_EQUAL(wtx.txout_address_is_mine.size(), tx->vpout.size());
        BOOST_CHECK(wtx.txout_address_is_mine[2] & ISMINE_SPENDABLE);
    }

    // A blinded transaction whose first output is someone else's basecoin and
    // whose second is a CT output to us. The anon wallet's record lists only
    // our output, so the address at record index 0 must be ours: the GUI shows
    // it as the address the transaction went to.
    {
        CMutableTransaction mtx;
        mtx.vin.resize(1);
        mtx.vin[0].prevout = COutPoint(InsecureRand256(), 0);
        mtx.vpout.push_back(MAKE_OUTPUT<CTxOutStandard>(1 * COIN, GetScriptForDestination(theirs)));
        OUTPUT_PTR<CTxOutCT> ct = MAKE_OUTPUT<CTxOutCT>();
        ct->scriptPubKey = GetScriptForDestination(ours);
        ct->vData.resize(33);
        mtx.vpout.push_back(ct);
        CTransactionRef tx = MakeTransactionRef(mtx);
        BOOST_REQUIRE(tx->HasBlindedValues());

        CTransactionRecord rtx;
        COutputRecord r;
        r.n = 1;
        r.nType = OUTPUT_CT;
        r.nFlags = ORF_OWNED;
        r.scriptPubKey = GetScriptForDestination(ours);
        rtx.InsertOutput(r);
        wallet->GetAnonWallet()->mapRecords[tx->GetHash()] = rtx;
        BOOST_REQUIRE(wallet->AddToWallet(CWalletTx(wallet.get(), tx)));

        interfaces::WalletTx wtx = iwallet->getWalletTx(tx->GetHash());
        BOOST_REQUIRE(wtx.has_rtx);
        BOOST_REQUIRE_EQUAL(wtx.txout_address.size(), wtx.rtx.vout.size());
        BOOST_CHECK(wtx.txout_address[0] == ours);
        BOOST_CHECK(!(wtx.txout_address[0] == theirs));
    }
}

// Issue #941: a label set in the GUI on a mining address (getnewminingaddress,
// purpose "receive_miner") must survive a restart, and keep its purpose.
BOOST_FIXTURE_TEST_CASE(miner_address_label_survives_reload, TestChain100Setup)
{
    std::shared_ptr<CWallet> wallet = MakeVeilTestWallet("mock", WalletDatabase::CreateMock(), true /* fLoad */);
    std::unique_ptr<interfaces::Wallet> iwallet = interfaces::MakeWallet(wallet);

    CKey key;
    key.MakeNewKey(true);
    {
        LOCK(wallet->cs_wallet);
        BOOST_REQUIRE(wallet->AddKeyPubKey(key, key.GetPubKey()));
    }
    const CTxDestination miner = key.GetPubKey().GetID();

    // As getnewminingaddress does, then as the GUI's label editors do (they
    // go through interfaces::Wallet, whose bench32 argument defaults to true).
    BOOST_REQUIRE(wallet->SetAddressBook(miner, "mined", "receive_miner"));
    BOOST_REQUIRE(iwallet->setAddressBook(miner, "renamed", ""));

    // Reload the address book from the database, as a restart does.
    {
        LOCK(wallet->cs_wallet);
        wallet->mapAddressBook.clear();
    }
    bool fFirstRun;
    BOOST_REQUIRE(wallet->LoadWallet(fFirstRun) == DBErrors::LOAD_OK);

    LOCK(wallet->cs_wallet);
    auto it = wallet->mapAddressBook.find(miner);
    BOOST_REQUIRE(it != wallet->mapAddressBook.end());
    BOOST_CHECK_EQUAL(it->second.name, "renamed");
    BOOST_CHECK_EQUAL(it->second.purpose, "receive_miner");
    // And nothing was saved under an address that doesn't exist.
    BOOST_CHECK(wallet->mapAddressBook.find(CTxDestination(CNoDestination())) == wallet->mapAddressBook.end());
}

BOOST_AUTO_TEST_SUITE_END()
