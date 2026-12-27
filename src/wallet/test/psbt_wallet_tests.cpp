// Copyright (c) 2017-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/common.h>
#include <key_io.h>
#include <rpc/server.h>
#include <script/sign.h>
#include <streams.h>
#include <util/strencodings.h>
#include <wallet/rpcwallet.h>
#include <wallet/wallet.h>
#include <univalue.h>

#include <boost/test/unit_test.hpp>
#include <test/test_veil.h>
#include <wallet/test/wallet_test_fixture.h>

extern bool ParseHDKeypath(std::string keypath_str, std::vector<uint32_t>& keypath);
extern UniValue decodepsbt(const JSONRPCRequest& request);

BOOST_FIXTURE_TEST_SUITE(psbt_wallet_tests, WalletTestingSetup)

BOOST_AUTO_TEST_CASE(psbt_updater_test)
{
    // Bitcoin's version of this test fed FillPSBT the BIP174 example, whose
    // transactions are Bitcoin-serialized and can't be read as Veil transactions.
    // Build the same situation from Veil transactions instead: an input spending a
    // P2SH 2-of-2 multisig, an input spending a P2SH-wrapped P2WSH 2-of-2 multisig,
    // one output paying the wallet and one paying someone else. Then check that the
    // updater adds exactly the scripts and BIP32 paths the wallet knows, and nothing
    // for the output that isn't the wallet's.

    // HD seed, so the wallet's keys have BIP32 paths.
    CKey seed = DecodeSecret("5KSSJQ7UNfFGwVgpCZDSHm5rVNhMFcFtvWM3zQ8mW4qNDEN7LFd"); // Mainnet and uncompressed form of cUkG8i1RFfWGWy5ziR11zJ5V4U4W3viSFCfyJmZnvQaUsd1xuF3T
    BOOST_REQUIRE(seed.IsValid());
    m_wallet.SetHDSeed(m_wallet.DeriveNewSeed(seed));
    m_wallet.NewKeyPool();

    // FillPSBT prefixes each path with the master key's fingerprint, the first four
    // bytes of its key ID. The master key comes straight from the seed.
    CExtKey master;
    master.SetSeed(seed.begin(), seed.size());
    const uint32_t fingerprint = ReadLE32(master.key.GetPubKey().GetID().begin());
    auto ExpectedPaths = [&](const std::vector<CPubKey>& keys) {
        std::map<CPubKey, std::vector<uint32_t>> paths;
        for (const CPubKey& key : keys) {
            std::vector<uint32_t> path;
            const std::string& keypath = m_wallet.mapKeyMetadata.at(key.GetID()).hdKeypath;
            BOOST_REQUIRE(keypath.size() > 2 && keypath.substr(0, 2) == "m/");
            BOOST_REQUIRE(ParseHDKeypath(keypath, path));
            path.insert(path.begin(), fingerprint);
            paths.emplace(key, path);
        }
        return paths;
    };
    auto NewKey = [&]() {
        CPubKey key;
        BOOST_REQUIRE(m_wallet.GetKeyFromPool(key));
        return key;
    };

    const CPubKey a1 = NewKey(), a2 = NewKey(), b1 = NewKey(), b2 = NewKey(), change = NewKey();
    const CScript rs1 = GetScriptForMultisig(2, {a1, a2}); // P2SH multisig
    const CScript ws1 = GetScriptForMultisig(2, {b1, b2}); // P2WSH multisig ...
    const CScript rs2 = GetScriptForWitness(ws1);          // ... wrapped in P2SH
    m_wallet.AddCScript(rs1);
    m_wallet.AddCScript(rs2);
    m_wallet.AddCScript(ws1);

    // The two previous transactions, known to the wallet.
    auto MakePrevTx = [&](const CScript& redeem_script, CAmount value) {
        CMutableTransaction prev;
        prev.vin.resize(1);
        prev.vin[0].prevout = COutPoint(InsecureRand256(), 0);
        prev.vpout.push_back(MAKE_OUTPUT<CTxOutStandard>(value, GetScriptForDestination(CScriptID(redeem_script))));
        CTransactionRef tx = MakeTransactionRef(prev);
        BOOST_REQUIRE(m_wallet.AddToWallet(CWalletTx(&m_wallet, tx)));
        return tx;
    };
    const CTransactionRef prev1 = MakePrevTx(rs1, 2 * COIN);
    const CTransactionRef prev2 = MakePrevTx(rs2, 3 * COIN);

    // The transaction to update: spend both, pay the wallet and an outsider.
    CKey outsider;
    outsider.MakeNewKey(true);
    CMutableTransaction mtx;
    mtx.vin.emplace_back(COutPoint(prev1->GetHash(), 0));
    mtx.vin.emplace_back(COutPoint(prev2->GetHash(), 0));
    mtx.vpout.push_back(MAKE_OUTPUT<CTxOutStandard>(3 * COIN, GetScriptForDestination(change.GetID())));
    mtx.vpout.push_back(MAKE_OUTPUT<CTxOutStandard>(1 * COIN, GetScriptForDestination(outsider.GetPubKey().GetID())));

    PartiallySignedTransaction psbtx;
    psbtx.tx = mtx;
    psbtx.inputs.resize(mtx.vin.size());
    psbtx.outputs.resize(mtx.vpout.size());

    // Use CTransaction for the constant parts of the
    // transaction to avoid rehashing.
    const CTransaction txConst(*psbtx.tx);

    // Fill transaction with our data, without signing.
    FillPSBT(&m_wallet, psbtx, &txConst, 1, false, true);

    // Input 0, plain P2SH: the redeemScript, both keys' paths, and the full
    // previous transaction (the non-witness UTXO), not the witness UTXO.
    const PSBTInput& in0 = psbtx.inputs.at(0);
    BOOST_CHECK(in0.redeem_script == rs1);
    BOOST_CHECK(in0.witness_script.empty());
    BOOST_REQUIRE(in0.non_witness_utxo);
    BOOST_CHECK(in0.non_witness_utxo->GetHash() == prev1->GetHash());
    BOOST_CHECK(in0.witness_utxo.IsNull());
    BOOST_CHECK(in0.hd_keypaths == ExpectedPaths({a1, a2}));
    BOOST_CHECK(in0.partial_sigs.empty());

    // Input 1, P2SH-P2WSH: the P2SH redeemScript and the witnessScript, both keys'
    // paths, and the witness UTXO rather than the full previous transaction.
    const PSBTInput& in1 = psbtx.inputs.at(1);
    BOOST_CHECK(in1.redeem_script == rs2);
    BOOST_CHECK(in1.witness_script == ws1);
    BOOST_CHECK(!in1.witness_utxo.IsNull());
    BOOST_CHECK(in1.witness_utxo.nValue == 3 * COIN);
    BOOST_CHECK(in1.witness_utxo.scriptPubKey == GetScriptForDestination(CScriptID(rs2)));
    BOOST_CHECK(!in1.non_witness_utxo);
    BOOST_CHECK(in1.hd_keypaths == ExpectedPaths({b1, b2}));
    BOOST_CHECK(in1.partial_sigs.empty());

    // Output 0 pays the wallet: its key's path. Output 1 isn't the wallet's: nothing.
    BOOST_CHECK(psbtx.outputs.at(0).hd_keypaths == ExpectedPaths({change}));
    BOOST_CHECK(psbtx.outputs.at(1).hd_keypaths.empty());
    BOOST_CHECK(psbtx.outputs.at(1).redeem_script.empty());

    // The updated PSBT survives a serialization round trip unchanged.
    CDataStream ssTx(SER_NETWORK, PROTOCOL_VERSION);
    ssTx << psbtx;
    const std::string hex = HexStr(ssTx);
    PartiallySignedTransaction psbtx2;
    ssTx >> psbtx2;
    CDataStream ssTx2(SER_NETWORK, PROTOCOL_VERSION);
    ssTx2 << psbtx2;
    BOOST_CHECK_EQUAL(hex, HexStr(ssTx2));
    BOOST_CHECK(psbtx2.IsSane());
}

BOOST_AUTO_TEST_CASE(parse_hd_keypath)
{
    std::vector<uint32_t> keypath;

    BOOST_CHECK(ParseHDKeypath("1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1", keypath));
    BOOST_CHECK(!ParseHDKeypath("///////////////////////////", keypath));

    BOOST_CHECK(ParseHDKeypath("1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1'/1", keypath));
    BOOST_CHECK(!ParseHDKeypath("//////////////////////////'/", keypath));

    BOOST_CHECK(ParseHDKeypath("1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/", keypath));
    BOOST_CHECK(!ParseHDKeypath("1///////////////////////////", keypath));

    BOOST_CHECK(ParseHDKeypath("1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1/1'/", keypath));
    BOOST_CHECK(!ParseHDKeypath("1/'//////////////////////////", keypath));

    BOOST_CHECK(ParseHDKeypath("", keypath));
    BOOST_CHECK(!ParseHDKeypath(" ", keypath));

    BOOST_CHECK(ParseHDKeypath("0", keypath));
    BOOST_CHECK(!ParseHDKeypath("O", keypath));

    BOOST_CHECK(ParseHDKeypath("0000'/0000'/0000'", keypath));
    BOOST_CHECK(!ParseHDKeypath("0000,/0000,/0000,", keypath));

    BOOST_CHECK(ParseHDKeypath("01234", keypath));
    BOOST_CHECK(!ParseHDKeypath("0x1234", keypath));

    BOOST_CHECK(ParseHDKeypath("1", keypath));
    BOOST_CHECK(!ParseHDKeypath(" 1", keypath));

    BOOST_CHECK(ParseHDKeypath("42", keypath));
    BOOST_CHECK(!ParseHDKeypath("m42", keypath));

    BOOST_CHECK(ParseHDKeypath("4294967295", keypath)); // 4294967295 == 0xFFFFFFFF (uint32_t max)
    BOOST_CHECK(!ParseHDKeypath("4294967296", keypath)); // 4294967296 == 0xFFFFFFFF (uint32_t max) + 1

    BOOST_CHECK(ParseHDKeypath("m", keypath));
    BOOST_CHECK(!ParseHDKeypath("n", keypath));

    BOOST_CHECK(ParseHDKeypath("m/", keypath));
    BOOST_CHECK(!ParseHDKeypath("n/", keypath));

    BOOST_CHECK(ParseHDKeypath("m/0", keypath));
    BOOST_CHECK(!ParseHDKeypath("n/0", keypath));

    BOOST_CHECK(ParseHDKeypath("m/0'", keypath));
    BOOST_CHECK(!ParseHDKeypath("m/0''", keypath));

    BOOST_CHECK(ParseHDKeypath("m/0'/0'", keypath));
    BOOST_CHECK(!ParseHDKeypath("m/'0/0'", keypath));

    BOOST_CHECK(ParseHDKeypath("m/0/0", keypath));
    BOOST_CHECK(!ParseHDKeypath("n/0/0", keypath));

    BOOST_CHECK(ParseHDKeypath("m/0/0/00", keypath));
    BOOST_CHECK(!ParseHDKeypath("m/0/0/f00", keypath));

    BOOST_CHECK(ParseHDKeypath("m/0/0/000000000000000000000000000000000000000000000000000000000000000000000000000000000000", keypath));
    BOOST_CHECK(!ParseHDKeypath("m/1/1/111111111111111111111111111111111111111111111111111111111111111111111111111111111111", keypath));

    BOOST_CHECK(ParseHDKeypath("m/0/00/0", keypath));
    BOOST_CHECK(!ParseHDKeypath("m/0'/00/'0", keypath));

    BOOST_CHECK(ParseHDKeypath("m/1/", keypath));
    BOOST_CHECK(!ParseHDKeypath("m/1//", keypath));

    BOOST_CHECK(ParseHDKeypath("m/0/4294967295", keypath)); // 4294967295 == 0xFFFFFFFF (uint32_t max)
    BOOST_CHECK(!ParseHDKeypath("m/0/4294967296", keypath)); // 4294967296 == 0xFFFFFFFF (uint32_t max) + 1

    BOOST_CHECK(ParseHDKeypath("m/4294967295", keypath)); // 4294967295 == 0xFFFFFFFF (uint32_t max)
    BOOST_CHECK(!ParseHDKeypath("m/4294967296", keypath)); // 4294967296 == 0xFFFFFFFF (uint32_t max) + 1
}

// Issue #881: a PSBT input that names an output its previous transaction
// doesn't have (here output 7 of a 2-output transaction) must be refused
// cleanly. walletprocesspsbt (FillPSBT), the signer and decodepsbt used to
// index past the end of the previous transaction's outputs and crash.
BOOST_AUTO_TEST_CASE(psbt_prevout_out_of_range)
{
    CKey key;
    key.MakeNewKey(true);
    {
        LOCK(m_wallet.cs_wallet);
        BOOST_REQUIRE(m_wallet.AddKeyPubKey(key, key.GetPubKey()));
    }

    // A two-output transaction in the wallet.
    CMutableTransaction prev;
    prev.vin.resize(1);
    prev.vin[0].prevout = COutPoint(InsecureRand256(), 0);
    prev.vpout.push_back(MAKE_OUTPUT<CTxOutStandard>(1 * COIN, GetScriptForDestination(key.GetPubKey().GetID())));
    prev.vpout.push_back(MAKE_OUTPUT<CTxOutStandard>(2 * COIN, GetScriptForDestination(key.GetPubKey().GetID())));
    const CTransactionRef prevTx = MakeTransactionRef(prev);
    BOOST_REQUIRE(m_wallet.AddToWallet(CWalletTx(&m_wallet, prevTx)));

    // A transaction spending its output 7.
    CMutableTransaction mtx;
    mtx.vin.emplace_back(COutPoint(prevTx->GetHash(), 7));
    mtx.vpout.push_back(MAKE_OUTPUT<CTxOutStandard>(1 * COIN, GetScriptForDestination(key.GetPubKey().GetID())));
    PartiallySignedTransaction psbtx;
    psbtx.tx = mtx;
    psbtx.inputs.resize(1);
    psbtx.outputs.resize(1);

    // walletprocesspsbt: an RPC error, not a crash.
    {
        PartiallySignedTransaction p(psbtx);
        const CTransaction txConst(*p.tx);
        BOOST_CHECK_THROW(FillPSBT(&m_wallet, p, &txConst, 1, false, true), UniValue);
        BOOST_CHECK_THROW(FillPSBT(&m_wallet, p, &txConst, 1, true, true), UniValue);
    }

    // The signer, given the previous transaction: can't sign, no crash.
    psbtx.inputs[0].non_witness_utxo = prevTx;
    {
        SignatureData sigdata;
        BOOST_CHECK(!SignPSBTInput(PublicOnlySigningProvider(&m_wallet), *psbtx.tx, psbtx.inputs[0], sigdata, 0, 1));
    }

    // decodepsbt: decodes, but the input's amount is unknown, so no fee.
    {
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << psbtx;
        JSONRPCRequest request;
        request.params.setArray();
        request.params.push_back(EncodeBase64((unsigned char*)ss.data(), ss.size()));
        UniValue result;
        BOOST_REQUIRE_NO_THROW(result = decodepsbt(request));
        BOOST_CHECK(find_value(result.get_obj(), "fee").isNull());
        BOOST_CHECK_EQUAL(find_value(result.get_obj(), "inputs").size(), 1U);
    }
}

BOOST_AUTO_TEST_SUITE_END()
