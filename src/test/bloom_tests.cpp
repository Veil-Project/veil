// Copyright (c) 2012-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bloom.h>

#include <amount.h>
#include <clientversion.h>
#include <consensus/merkle.h>
#include <hash.h>
#include <key.h>
#include <key_io.h>
#include <merkleblock.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <random.h>
#include <script/script.h>
#include <serialize.h>
#include <streams.h>
#include <uint256.h>
#include <util/system.h>
#include <util/strencodings.h>
#include <test/test_veil.h>

#include <vector>

#include <boost/test/unit_test.hpp>

// --- Veil fixture helpers -------------------------------------------------
// The upstream bloom/merkleblock tests embedded Bitcoin-serialized transactions
// and blocks. Those cannot be deserialized into Veil's CTransaction/CBlock
// (different header format and the vpout output model), so the tx/block-driven
// cases below build Veil objects directly from controlled inputs and derive the
// txids/outpoints they assert from those objects rather than hard-coding Bitcoin
// hashes. The bloom-filter serialization cases (bloom_create_*) and rolling_bloom
// are algorithm-only and unchanged.

static CTxOutBaseRef MakeOut(CAmount nValue, const CScript& scriptPubKey)
{
    auto out = MAKE_OUTPUT<CTxOutStandard>();
    out->SetValue(nValue);
    out->SetScriptPubKey(scriptPubKey);
    return out;
}

static CScript P2PKH(const uint160& h)
{
    return CScript() << OP_DUP << OP_HASH160 << ToByteVector(h) << OP_EQUALVERIFY << OP_CHECKSIG;
}

static CScript P2PK(const std::vector<unsigned char>& pubkey)
{
    return CScript() << pubkey << OP_CHECKSIG;
}

// Finalise a block's header into Veil's post-PoW-update ("new") format so the
// merkle root lives in the header (needed for GetHash()/merkleblock checks).
static void FinalizeBlock(CBlock& block)
{
    block.nTime = 1700000000; // comfortably past every network's nPowTimeStampActive
    block.nVersion = (NEW_POW_BLOCK_VERSION << BITS_TO_BLOCK_VERSION) | CBlockHeader::SHA256D_BLOCK;
    bool mutated;
    block.hashMerkleRoot = BlockMerkleRoot(block, &mutated);
    block.hashWitnessMerkleRoot = BlockWitnessMerkleRoot(block, &mutated);
    block.hashAccumulators = SerializeHash(block.mapAccumulatorHashes);
}

// A four-transaction block exercising pay-to-pubkey matching and spend-based
// outpoint propagation:
//   vtx[0] plain tx (matched by hash)
//   vtx[1] pays to `pubkey` (P2PK)
//   vtx[2] spends vtx[1]:0 (reached only when UPDATE_ALL adds that outpoint)
//   vtx[3] pays to `pubkey` again (P2PK)
static CBlock BuildP2PKSpendBlock(const std::vector<unsigned char>& pubkey)
{
    CBlock block;
    block.hashPrevBlock = uint256S("0x02");
    block.nBits = 0x207fffff;
    block.vtx.resize(4);

    CMutableTransaction t0;
    t0.vin.resize(1); t0.vin[0].prevout = COutPoint(uint256S("0x20"), 0);
    t0.vpout.resize(1); t0.vpout[0] = MakeOut(1 * COIN, CScript() << OP_TRUE);
    block.vtx[0] = MakeTransactionRef(t0);

    CMutableTransaction t1;
    t1.vin.resize(1); t1.vin[0].prevout = COutPoint(uint256S("0x21"), 0);
    t1.vpout.resize(1); t1.vpout[0] = MakeOut(1 * COIN, P2PK(pubkey));
    block.vtx[1] = MakeTransactionRef(t1);

    CMutableTransaction t2;
    t2.vin.resize(1); t2.vin[0].prevout = COutPoint(block.vtx[1]->GetHash(), 0);
    t2.vpout.resize(1); t2.vpout[0] = MakeOut(1 * COIN, CScript() << OP_TRUE);
    block.vtx[2] = MakeTransactionRef(t2);

    CMutableTransaction t3;
    t3.vin.resize(1); t3.vin[0].prevout = COutPoint(uint256S("0x23"), 0);
    t3.vpout.resize(1); t3.vpout[0] = MakeOut(1 * COIN, P2PK(pubkey));
    block.vtx[3] = MakeTransactionRef(t3);

    FinalizeBlock(block);
    return block;
}

// A seven-transaction block with a pay-to-pubkey output at vtx[0] and a P2PKH
// output (hash160 `h160`) at vtx[3]; the rest are anyone-can-spend.
static CBlock BuildSevenTxBlock(const std::vector<unsigned char>& pubkey, const uint160& h160)
{
    CBlock block;
    block.hashPrevBlock = uint256S("0x04");
    block.nBits = 0x207fffff;
    block.vtx.resize(7);
    for (int i = 0; i < 7; i++) {
        CMutableTransaction t;
        t.vin.resize(1);
        t.vin[0].prevout = COutPoint(uint256S("0x40"), (uint32_t)i);
        t.vin[0].scriptSig = CScript() << (int64_t)(i + 1);
        t.vpout.resize(1);
        CScript spk;
        if (i == 0) spk = P2PK(pubkey);
        else if (i == 3) spk = P2PKH(h160);
        else spk = CScript() << OP_TRUE;
        t.vpout[0] = MakeOut((CAmount)(i + 1) * COIN, spk);
        block.vtx[i] = MakeTransactionRef(t);
    }
    FinalizeBlock(block);
    return block;
}
// --------------------------------------------------------------------------

BOOST_FIXTURE_TEST_SUITE(bloom_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(bloom_create_insert_serialize)
{
    CBloomFilter filter(3, 0.01, 0, BLOOM_UPDATE_ALL);

    filter.insert(ParseHex("99108ad8ed9bb6274d3980bab5a85c048f0950c8"));
    BOOST_CHECK_MESSAGE( filter.contains(ParseHex("99108ad8ed9bb6274d3980bab5a85c048f0950c8")), "Bloom filter doesn't contain just-inserted object!");
    // One bit different in first byte
    BOOST_CHECK_MESSAGE(!filter.contains(ParseHex("19108ad8ed9bb6274d3980bab5a85c048f0950c8")), "Bloom filter contains something it shouldn't!");

    filter.insert(ParseHex("b5a2c786d9ef4658287ced5914b37a1b4aa32eee"));
    BOOST_CHECK_MESSAGE(filter.contains(ParseHex("b5a2c786d9ef4658287ced5914b37a1b4aa32eee")), "Bloom filter doesn't contain just-inserted object (2)!");

    filter.insert(ParseHex("b9300670b4c5366e95b2699e8b18bc75e5f729c5"));
    BOOST_CHECK_MESSAGE(filter.contains(ParseHex("b9300670b4c5366e95b2699e8b18bc75e5f729c5")), "Bloom filter doesn't contain just-inserted object (3)!");

    CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
    stream << filter;

    std::vector<unsigned char> vch = ParseHex("03614e9b050000000000000001");
    std::vector<char> expected(vch.size());

    for (unsigned int i = 0; i < vch.size(); i++)
        expected[i] = (char)vch[i];

    BOOST_CHECK_EQUAL_COLLECTIONS(stream.begin(), stream.end(), expected.begin(), expected.end());

    BOOST_CHECK_MESSAGE( filter.contains(ParseHex("99108ad8ed9bb6274d3980bab5a85c048f0950c8")), "Bloom filter doesn't contain just-inserted object!");
    filter.clear();
    BOOST_CHECK_MESSAGE( !filter.contains(ParseHex("99108ad8ed9bb6274d3980bab5a85c048f0950c8")), "Bloom filter should be empty!");
}

BOOST_AUTO_TEST_CASE(bloom_create_insert_serialize_with_tweak)
{
    // Same test as bloom_create_insert_serialize, but we add a nTweak of 100
    CBloomFilter filter(3, 0.01, 2147483649UL, BLOOM_UPDATE_ALL);

    filter.insert(ParseHex("99108ad8ed9bb6274d3980bab5a85c048f0950c8"));
    BOOST_CHECK_MESSAGE( filter.contains(ParseHex("99108ad8ed9bb6274d3980bab5a85c048f0950c8")), "Bloom filter doesn't contain just-inserted object!");
    // One bit different in first byte
    BOOST_CHECK_MESSAGE(!filter.contains(ParseHex("19108ad8ed9bb6274d3980bab5a85c048f0950c8")), "Bloom filter contains something it shouldn't!");

    filter.insert(ParseHex("b5a2c786d9ef4658287ced5914b37a1b4aa32eee"));
    BOOST_CHECK_MESSAGE(filter.contains(ParseHex("b5a2c786d9ef4658287ced5914b37a1b4aa32eee")), "Bloom filter doesn't contain just-inserted object (2)!");

    filter.insert(ParseHex("b9300670b4c5366e95b2699e8b18bc75e5f729c5"));
    BOOST_CHECK_MESSAGE(filter.contains(ParseHex("b9300670b4c5366e95b2699e8b18bc75e5f729c5")), "Bloom filter doesn't contain just-inserted object (3)!");

    CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
    stream << filter;

    std::vector<unsigned char> vch = ParseHex("03ce4299050000000100008001");
    std::vector<char> expected(vch.size());

    for (unsigned int i = 0; i < vch.size(); i++)
        expected[i] = (char)vch[i];

    BOOST_CHECK_EQUAL_COLLECTIONS(stream.begin(), stream.end(), expected.begin(), expected.end());
}

BOOST_AUTO_TEST_CASE(bloom_create_insert_key)
{
    std::string strSecret = std::string("5Kg1gnAjaLfKiwhhPpGS3QfRg2m6awQvaj98JCZBZQ5SuS2F15C");
    CKey key = DecodeSecret(strSecret);
    CPubKey pubkey = key.GetPubKey();
    std::vector<unsigned char> vchPubKey(pubkey.begin(), pubkey.end());

    CBloomFilter filter(2, 0.001, 0, BLOOM_UPDATE_ALL);
    filter.insert(vchPubKey);
    uint160 hash = pubkey.GetID();
    filter.insert(std::vector<unsigned char>(hash.begin(), hash.end()));

    CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
    stream << filter;

    std::vector<unsigned char> vch = ParseHex("038fc16b080000000000000001");
    std::vector<char> expected(vch.size());

    for (unsigned int i = 0; i < vch.size(); i++)
        expected[i] = (char)vch[i];

    BOOST_CHECK_EQUAL_COLLECTIONS(stream.begin(), stream.end(), expected.begin(), expected.end());
}

BOOST_AUTO_TEST_CASE(bloom_match)
{
    // A Veil transaction we fully control: one input whose scriptSig pushes a
    // known signature and pubkey, and two standard P2PKH outputs.
    const std::vector<unsigned char> sig = ParseHex("30450220070aca44506c5cef3a16ed519d7c3c39f8aab192c4e1c90d065f37b8a4af6141022100a8e160b856c2d43d27d8fba71e5aef6405b8643ac4cb7cb3c462aced7f14711a01");
    const std::vector<unsigned char> pubkey = ParseHex("046d11fee51b0e60666d5049a9101a72741df480b96ee26488a4d3466b95c9a40ac5eeef87e10a5cd336c19a84565f80fa6c547957b7700ff4dfbdefe76036c339");
    const uint160 h0(ParseHex("04943fdd508053c75000106d3bc6e2754dbcff19"));
    const uint160 h1(ParseHex("a266436d2965547608b9e15d9032a7b9d64fa431"));
    const COutPoint prevOutPoint(uint256S("0x90c122d70786e899529d71dbeba91ba216982fb6ba58f3bdaab65e73b7e9260b"), 0);

    CMutableTransaction mtx;
    mtx.vin.resize(1);
    mtx.vin[0].prevout = prevOutPoint;
    mtx.vin[0].scriptSig = CScript() << sig << pubkey;
    mtx.vpout.resize(2);
    mtx.vpout[0] = MakeOut(1 * COIN, P2PKH(h0));
    mtx.vpout[1] = MakeOut(1 * COIN, P2PKH(h1));
    CTransaction tx(mtx);

    // A tx that spends tx:0 (so an added outpoint propagates a match to it).
    CMutableTransaction mspend;
    mspend.vin.resize(1);
    mspend.vin[0].prevout = COutPoint(tx.GetHash(), 0);
    mspend.vin[0].scriptSig = CScript() << OP_1;
    mspend.vpout.resize(1);
    mspend.vpout[0] = MakeOut(1 * COIN, P2PKH(h1));
    CTransaction spendingTx(mspend);

    CBloomFilter filter(10, 0.000001, 0, BLOOM_UPDATE_ALL);
    filter.insert(tx.GetHash());
    BOOST_CHECK_MESSAGE(filter.IsRelevantAndUpdate(tx), "Bloom filter didn't match tx hash");

    filter = CBloomFilter(10, 0.000001, 0, BLOOM_UPDATE_ALL);
    // tx hash inserted as raw bytes rather than via the uint256 overload
    filter.insert(std::vector<unsigned char>(tx.GetHash().begin(), tx.GetHash().end()));
    BOOST_CHECK_MESSAGE(filter.IsRelevantAndUpdate(tx), "Bloom filter didn't match manually serialized tx hash");

    filter = CBloomFilter(10, 0.000001, 0, BLOOM_UPDATE_ALL);
    filter.insert(sig);
    BOOST_CHECK_MESSAGE(filter.IsRelevantAndUpdate(tx), "Bloom filter didn't match input signature");

    filter = CBloomFilter(10, 0.000001, 0, BLOOM_UPDATE_ALL);
    filter.insert(pubkey);
    BOOST_CHECK_MESSAGE(filter.IsRelevantAndUpdate(tx), "Bloom filter didn't match input pub key");

    filter = CBloomFilter(10, 0.000001, 0, BLOOM_UPDATE_ALL);
    filter.insert(std::vector<unsigned char>(h0.begin(), h0.end()));
    BOOST_CHECK_MESSAGE(filter.IsRelevantAndUpdate(tx), "Bloom filter didn't match output address");
    BOOST_CHECK_MESSAGE(filter.IsRelevantAndUpdate(spendingTx), "Bloom filter didn't add output");

    filter = CBloomFilter(10, 0.000001, 0, BLOOM_UPDATE_ALL);
    filter.insert(std::vector<unsigned char>(h1.begin(), h1.end()));
    BOOST_CHECK_MESSAGE(filter.IsRelevantAndUpdate(tx), "Bloom filter didn't match output address");

    filter = CBloomFilter(10, 0.000001, 0, BLOOM_UPDATE_ALL);
    filter.insert(prevOutPoint);
    BOOST_CHECK_MESSAGE(filter.IsRelevantAndUpdate(tx), "Bloom filter didn't match COutPoint");

    filter = CBloomFilter(10, 0.000001, 0, BLOOM_UPDATE_ALL);
    {
        std::vector<unsigned char> data(32 + sizeof(unsigned int));
        memcpy(data.data(), prevOutPoint.hash.begin(), 32);
        memcpy(data.data()+32, &prevOutPoint.n, sizeof(unsigned int));
        filter.insert(data);
    }
    BOOST_CHECK_MESSAGE(filter.IsRelevantAndUpdate(tx), "Bloom filter didn't match manually serialized COutPoint");

    filter = CBloomFilter(10, 0.000001, 0, BLOOM_UPDATE_ALL);
    filter.insert(uint256S("00000009e784f32f62ef849763d4f45b98e07ba658647343b915ff832b110436"));
    BOOST_CHECK_MESSAGE(!filter.IsRelevantAndUpdate(tx), "Bloom filter matched random tx hash");

    filter = CBloomFilter(10, 0.000001, 0, BLOOM_UPDATE_ALL);
    filter.insert(ParseHex("0000006d2965547608b9e15d9032a7b9d64fa431"));
    BOOST_CHECK_MESSAGE(!filter.IsRelevantAndUpdate(tx), "Bloom filter matched random address");

    filter = CBloomFilter(10, 0.000001, 0, BLOOM_UPDATE_ALL);
    filter.insert(COutPoint(prevOutPoint.hash, 1));
    BOOST_CHECK_MESSAGE(!filter.IsRelevantAndUpdate(tx), "Bloom filter matched COutPoint for an output we didn't care about");

    filter = CBloomFilter(10, 0.000001, 0, BLOOM_UPDATE_ALL);
    filter.insert(COutPoint(uint256S("0x000000d70786e899529d71dbeba91ba216982fb6ba58f3bdaab65e73b7e9260b"), 0));
    BOOST_CHECK_MESSAGE(!filter.IsRelevantAndUpdate(tx), "Bloom filter matched COutPoint for an output we didn't care about");
}

BOOST_AUTO_TEST_CASE(merkle_block_1)
{
    CBlock block = getBlock13b8a(); // nine deterministic Veil transactions
    CBloomFilter filter(10, 0.000001, 0, BLOOM_UPDATE_ALL);
    // Match the last transaction (index 8)
    const uint256 last = block.vtx[8]->GetHash();
    filter.insert(last);

    CMerkleBlock merkleBlock(block, filter);
    BOOST_CHECK_EQUAL(merkleBlock.header.GetHash().GetHex(), block.GetHash().GetHex());

    BOOST_CHECK_EQUAL(merkleBlock.vMatchedTxn.size(), 1U);
    std::pair<unsigned int, uint256> pair = merkleBlock.vMatchedTxn[0];

    BOOST_CHECK(merkleBlock.vMatchedTxn[0].second == last);
    BOOST_CHECK(merkleBlock.vMatchedTxn[0].first == 8);

    std::vector<uint256> vMatched;
    std::vector<unsigned int> vIndex;
    BOOST_CHECK(merkleBlock.txn.ExtractMatches(vMatched, vIndex) == block.hashMerkleRoot);
    BOOST_CHECK(vMatched.size() == merkleBlock.vMatchedTxn.size());
    for (unsigned int i = 0; i < vMatched.size(); i++)
        BOOST_CHECK(vMatched[i] == merkleBlock.vMatchedTxn[i].second);

    // Also match the 8th transaction (index 7)
    const uint256 eighth = block.vtx[7]->GetHash();
    filter.insert(eighth);
    merkleBlock = CMerkleBlock(block, filter);
    BOOST_CHECK(merkleBlock.header.GetHash() == block.GetHash());

    BOOST_CHECK(merkleBlock.vMatchedTxn.size() == 2);

    BOOST_CHECK(merkleBlock.vMatchedTxn[1] == pair);

    BOOST_CHECK(merkleBlock.vMatchedTxn[0].second == eighth);
    BOOST_CHECK(merkleBlock.vMatchedTxn[0].first == 7);

    BOOST_CHECK(merkleBlock.txn.ExtractMatches(vMatched, vIndex) == block.hashMerkleRoot);
    BOOST_CHECK(vMatched.size() == merkleBlock.vMatchedTxn.size());
    for (unsigned int i = 0; i < vMatched.size(); i++)
        BOOST_CHECK(vMatched[i] == merkleBlock.vMatchedTxn[i].second);
}

BOOST_AUTO_TEST_CASE(merkle_block_2)
{
    // 65-byte pay-to-pubkey key (Solver classifies the output as TX_PUBKEY).
    const std::vector<unsigned char> pubkey = ParseHex("04eaafc2314def4ca98ac970241bcab022b9c1e1f4ea423a20f134c876f2c01ec0f0dd5b2e86e7168cefe0d81113c3807420ce13ad1357231a2252247d97a46a91");
    CBlock block = BuildP2PKSpendBlock(pubkey);

    CBloomFilter filter(10, 0.000001, 0, BLOOM_UPDATE_ALL);
    // Match the first transaction by hash
    filter.insert(block.vtx[0]->GetHash());

    CMerkleBlock merkleBlock(block, filter);
    BOOST_CHECK(merkleBlock.header.GetHash() == block.GetHash());

    BOOST_CHECK(merkleBlock.vMatchedTxn.size() == 1);
    std::pair<unsigned int, uint256> pair = merkleBlock.vMatchedTxn[0];

    BOOST_CHECK(merkleBlock.vMatchedTxn[0].second == block.vtx[0]->GetHash());
    BOOST_CHECK(merkleBlock.vMatchedTxn[0].first == 0);

    std::vector<uint256> vMatched;
    std::vector<unsigned int> vIndex;
    BOOST_CHECK(merkleBlock.txn.ExtractMatches(vMatched, vIndex) == block.hashMerkleRoot);
    BOOST_CHECK(vMatched.size() == merkleBlock.vMatchedTxn.size());
    for (unsigned int i = 0; i < vMatched.size(); i++)
        BOOST_CHECK(vMatched[i] == merkleBlock.vMatchedTxn[i].second);

    // Match the pay-to-pubkey output. This matches vtx[1] (output), vtx[2]
    // (spends vtx[1]:0, reached via the UPDATE_ALL outpoint), and vtx[3]
    // (pays the same pubkey) -> four matches total.
    filter.insert(pubkey);

    merkleBlock = CMerkleBlock(block, filter);
    BOOST_CHECK(merkleBlock.header.GetHash() == block.GetHash());

    BOOST_CHECK(merkleBlock.vMatchedTxn.size() == 4);

    BOOST_CHECK(pair == merkleBlock.vMatchedTxn[0]);

    BOOST_CHECK(merkleBlock.vMatchedTxn[1].second == block.vtx[1]->GetHash());
    BOOST_CHECK(merkleBlock.vMatchedTxn[1].first == 1);

    BOOST_CHECK(merkleBlock.vMatchedTxn[2].second == block.vtx[2]->GetHash());
    BOOST_CHECK(merkleBlock.vMatchedTxn[2].first == 2);

    BOOST_CHECK(merkleBlock.vMatchedTxn[3].second == block.vtx[3]->GetHash());
    BOOST_CHECK(merkleBlock.vMatchedTxn[3].first == 3);

    BOOST_CHECK(merkleBlock.txn.ExtractMatches(vMatched, vIndex) == block.hashMerkleRoot);
    BOOST_CHECK(vMatched.size() == merkleBlock.vMatchedTxn.size());
    for (unsigned int i = 0; i < vMatched.size(); i++)
        BOOST_CHECK(vMatched[i] == merkleBlock.vMatchedTxn[i].second);
}

BOOST_AUTO_TEST_CASE(merkle_block_2_with_update_none)
{
    const std::vector<unsigned char> pubkey = ParseHex("04eaafc2314def4ca98ac970241bcab022b9c1e1f4ea423a20f134c876f2c01ec0f0dd5b2e86e7168cefe0d81113c3807420ce13ad1357231a2252247d97a46a91");
    CBlock block = BuildP2PKSpendBlock(pubkey);

    CBloomFilter filter(10, 0.000001, 0, BLOOM_UPDATE_NONE);
    // Match the first transaction by hash
    filter.insert(block.vtx[0]->GetHash());

    CMerkleBlock merkleBlock(block, filter);
    BOOST_CHECK(merkleBlock.header.GetHash() == block.GetHash());

    BOOST_CHECK(merkleBlock.vMatchedTxn.size() == 1);
    std::pair<unsigned int, uint256> pair = merkleBlock.vMatchedTxn[0];

    BOOST_CHECK(merkleBlock.vMatchedTxn[0].second == block.vtx[0]->GetHash());
    BOOST_CHECK(merkleBlock.vMatchedTxn[0].first == 0);

    std::vector<uint256> vMatched;
    std::vector<unsigned int> vIndex;
    BOOST_CHECK(merkleBlock.txn.ExtractMatches(vMatched, vIndex) == block.hashMerkleRoot);
    BOOST_CHECK(vMatched.size() == merkleBlock.vMatchedTxn.size());
    for (unsigned int i = 0; i < vMatched.size(); i++)
        BOOST_CHECK(vMatched[i] == merkleBlock.vMatchedTxn[i].second);

    // With UPDATE_NONE the matched output's outpoint is not added, so vtx[2]
    // (which spends vtx[1]) is NOT matched. Only vtx[1] and vtx[3] (both pay
    // the pubkey) match, plus vtx[0] by hash -> three matches (indices 0,1,3).
    filter.insert(pubkey);

    merkleBlock = CMerkleBlock(block, filter);
    BOOST_CHECK(merkleBlock.header.GetHash() == block.GetHash());

    BOOST_CHECK(merkleBlock.vMatchedTxn.size() == 3);

    BOOST_CHECK(pair == merkleBlock.vMatchedTxn[0]);

    BOOST_CHECK(merkleBlock.vMatchedTxn[1].second == block.vtx[1]->GetHash());
    BOOST_CHECK(merkleBlock.vMatchedTxn[1].first == 1);

    BOOST_CHECK(merkleBlock.vMatchedTxn[2].second == block.vtx[3]->GetHash());
    BOOST_CHECK(merkleBlock.vMatchedTxn[2].first == 3);

    BOOST_CHECK(merkleBlock.txn.ExtractMatches(vMatched, vIndex) == block.hashMerkleRoot);
    BOOST_CHECK(vMatched.size() == merkleBlock.vMatchedTxn.size());
    for (unsigned int i = 0; i < vMatched.size(); i++)
        BOOST_CHECK(vMatched[i] == merkleBlock.vMatchedTxn[i].second);
}

BOOST_AUTO_TEST_CASE(merkle_block_3_and_serialize)
{
    // Single-transaction block.
    CBlock block;
    block.hashPrevBlock = uint256S("0x03");
    block.nBits = 0x207fffff;
    block.vtx.resize(1);
    CMutableTransaction t0;
    t0.vin.resize(1); t0.vin[0].prevout = COutPoint(uint256S("0x30"), 0);
    t0.vpout.resize(1); t0.vpout[0] = MakeOut(1 * COIN, CScript() << OP_TRUE);
    block.vtx[0] = MakeTransactionRef(t0);
    FinalizeBlock(block);

    CBloomFilter filter(10, 0.000001, 0, BLOOM_UPDATE_ALL);
    // Match the only transaction
    filter.insert(block.vtx[0]->GetHash());

    CMerkleBlock merkleBlock(block, filter);
    BOOST_CHECK(merkleBlock.header.GetHash() == block.GetHash());

    BOOST_CHECK(merkleBlock.vMatchedTxn.size() == 1);

    BOOST_CHECK(merkleBlock.vMatchedTxn[0].second == block.vtx[0]->GetHash());
    BOOST_CHECK(merkleBlock.vMatchedTxn[0].first == 0);

    std::vector<uint256> vMatched;
    std::vector<unsigned int> vIndex;
    BOOST_CHECK(merkleBlock.txn.ExtractMatches(vMatched, vIndex) == block.hashMerkleRoot);
    BOOST_CHECK(vMatched.size() == merkleBlock.vMatchedTxn.size());
    for (unsigned int i = 0; i < vMatched.size(); i++)
        BOOST_CHECK(vMatched[i] == merkleBlock.vMatchedTxn[i].second);

    // Serialize/deserialize round-trip (Veil format). The upstream test compared
    // against a hard-coded Bitcoin byte string; here we verify the merkle block
    // survives a round trip and still extracts the same matches/root.
    CDataStream merkleStream(SER_NETWORK, PROTOCOL_VERSION);
    merkleStream << merkleBlock;

    CMerkleBlock merkleBlock2;
    merkleStream >> merkleBlock2;

    BOOST_CHECK(merkleBlock2.header.GetHash() == merkleBlock.header.GetHash());

    std::vector<uint256> vMatched2;
    std::vector<unsigned int> vIndex2;
    BOOST_CHECK(merkleBlock2.txn.ExtractMatches(vMatched2, vIndex2) == block.hashMerkleRoot);
    BOOST_CHECK(vMatched2 == vMatched);
    BOOST_CHECK(vIndex2 == vIndex);
}

BOOST_AUTO_TEST_CASE(merkle_block_4)
{
    const std::vector<unsigned char> pubkey = ParseHex("04eaafc2314def4ca98ac970241bcab022b9c1e1f4ea423a20f134c876f2c01ec0f0dd5b2e86e7168cefe0d81113c3807420ce13ad1357231a2252247d97a46a91");
    const uint160 h160(ParseHex("b6efd80d99179f4f4ff6f4dd0a007d018c385d21"));
    CBlock block = BuildSevenTxBlock(pubkey, h160);

    CBloomFilter filter(10, 0.000001, 0, BLOOM_UPDATE_ALL);
    // Match the last transaction (index 6)
    const uint256 last = block.vtx[6]->GetHash();
    filter.insert(last);

    CMerkleBlock merkleBlock(block, filter);
    BOOST_CHECK(merkleBlock.header.GetHash() == block.GetHash());

    BOOST_CHECK(merkleBlock.vMatchedTxn.size() == 1);
    std::pair<unsigned int, uint256> pair = merkleBlock.vMatchedTxn[0];

    BOOST_CHECK(merkleBlock.vMatchedTxn[0].second == last);
    BOOST_CHECK(merkleBlock.vMatchedTxn[0].first == 6);

    std::vector<uint256> vMatched;
    std::vector<unsigned int> vIndex;
    BOOST_CHECK(merkleBlock.txn.ExtractMatches(vMatched, vIndex) == block.hashMerkleRoot);
    BOOST_CHECK(vMatched.size() == merkleBlock.vMatchedTxn.size());
    for (unsigned int i = 0; i < vMatched.size(); i++)
        BOOST_CHECK(vMatched[i] == merkleBlock.vMatchedTxn[i].second);

    // Also match the 4th transaction (index 3)
    const uint256 fourth = block.vtx[3]->GetHash();
    filter.insert(fourth);
    merkleBlock = CMerkleBlock(block, filter);
    BOOST_CHECK(merkleBlock.header.GetHash() == block.GetHash());

    BOOST_CHECK(merkleBlock.vMatchedTxn.size() == 2);

    BOOST_CHECK(merkleBlock.vMatchedTxn[0].second == fourth);
    BOOST_CHECK(merkleBlock.vMatchedTxn[0].first == 3);

    BOOST_CHECK(merkleBlock.vMatchedTxn[1] == pair);

    BOOST_CHECK(merkleBlock.txn.ExtractMatches(vMatched, vIndex) == block.hashMerkleRoot);
    BOOST_CHECK(vMatched.size() == merkleBlock.vMatchedTxn.size());
    for (unsigned int i = 0; i < vMatched.size(); i++)
        BOOST_CHECK(vMatched[i] == merkleBlock.vMatchedTxn[i].second);
}

BOOST_AUTO_TEST_CASE(merkle_block_4_test_p2pubkey_only)
{
    const std::vector<unsigned char> pubkey = ParseHex("04eaafc2314def4ca98ac970241bcab022b9c1e1f4ea423a20f134c876f2c01ec0f0dd5b2e86e7168cefe0d81113c3807420ce13ad1357231a2252247d97a46a91");
    const uint160 h160(ParseHex("b6efd80d99179f4f4ff6f4dd0a007d018c385d21"));
    CBlock block = BuildSevenTxBlock(pubkey, h160);

    CBloomFilter filter(10, 0.000001, 0, BLOOM_UPDATE_P2PUBKEY_ONLY);
    // Match the pay-to-pubkey output (vtx[0]) ...
    filter.insert(pubkey);
    // ... and the P2PKH output of vtx[3]
    filter.insert(std::vector<unsigned char>(h160.begin(), h160.end()));

    CMerkleBlock merkleBlock(block, filter);
    BOOST_CHECK(merkleBlock.header.GetHash() == block.GetHash());

    // The pay-to-pubkey output's outpoint is added (P2PUBKEY_ONLY) ...
    BOOST_CHECK(filter.contains(COutPoint(block.vtx[0]->GetHash(), 0)));
    // ... but the P2PKH output's outpoint is not.
    BOOST_CHECK(!filter.contains(COutPoint(block.vtx[3]->GetHash(), 0)));
}

BOOST_AUTO_TEST_CASE(merkle_block_4_test_update_none)
{
    const std::vector<unsigned char> pubkey = ParseHex("04eaafc2314def4ca98ac970241bcab022b9c1e1f4ea423a20f134c876f2c01ec0f0dd5b2e86e7168cefe0d81113c3807420ce13ad1357231a2252247d97a46a91");
    const uint160 h160(ParseHex("b6efd80d99179f4f4ff6f4dd0a007d018c385d21"));
    CBlock block = BuildSevenTxBlock(pubkey, h160);

    CBloomFilter filter(10, 0.000001, 0, BLOOM_UPDATE_NONE);
    filter.insert(pubkey);
    filter.insert(std::vector<unsigned char>(h160.begin(), h160.end()));

    CMerkleBlock merkleBlock(block, filter);
    BOOST_CHECK(merkleBlock.header.GetHash() == block.GetHash());

    // With UPDATE_NONE no outpoints are added.
    BOOST_CHECK(!filter.contains(COutPoint(block.vtx[0]->GetHash(), 0)));
    BOOST_CHECK(!filter.contains(COutPoint(block.vtx[3]->GetHash(), 0)));
}

static std::vector<unsigned char> RandomData()
{
    uint256 r = InsecureRand256();
    return std::vector<unsigned char>(r.begin(), r.end());
}

BOOST_AUTO_TEST_CASE(rolling_bloom)
{
    // last-100-entry, 1% false positive:
    CRollingBloomFilter rb1(100, 0.01);

    // Overfill:
    static const int DATASIZE=399;
    std::vector<unsigned char> data[DATASIZE];
    for (int i = 0; i < DATASIZE; i++) {
        data[i] = RandomData();
        rb1.insert(data[i]);
    }
    // Last 100 guaranteed to be remembered:
    for (int i = 299; i < DATASIZE; i++) {
        BOOST_CHECK(rb1.contains(data[i]));
    }

    // false positive rate is 1%, so we should get about 100 hits if
    // testing 10,000 random keys. We get worst-case false positive
    // behavior when the filter is as full as possible, which is
    // when we've inserted one minus an integer multiple of nElement*2.
    unsigned int nHits = 0;
    for (int i = 0; i < 10000; i++) {
        if (rb1.contains(RandomData()))
            ++nHits;
    }
    // Run test_veil with --log_level=message to see BOOST_TEST_MESSAGEs:
    BOOST_TEST_MESSAGE("RollingBloomFilter got " << nHits << " false positives (~100 expected)");

    // Insanely unlikely to get a fp count outside this range:
    BOOST_CHECK(nHits > 25);
    BOOST_CHECK(nHits < 175);

    BOOST_CHECK(rb1.contains(data[DATASIZE-1]));
    rb1.reset();
    BOOST_CHECK(!rb1.contains(data[DATASIZE-1]));

    // Now roll through data, make sure last 100 entries
    // are always remembered:
    for (int i = 0; i < DATASIZE; i++) {
        if (i >= 100)
            BOOST_CHECK(rb1.contains(data[i-100]));
        rb1.insert(data[i]);
        BOOST_CHECK(rb1.contains(data[i]));
    }

    // Insert 999 more random entries:
    for (int i = 0; i < 999; i++) {
        std::vector<unsigned char> d = RandomData();
        rb1.insert(d);
        BOOST_CHECK(rb1.contains(d));
    }
    // Sanity check to make sure the filter isn't just filling up:
    nHits = 0;
    for (int i = 0; i < DATASIZE; i++) {
        if (rb1.contains(data[i]))
            ++nHits;
    }
    // Expect about 5 false positives, more than 100 means
    // something is definitely broken.
    BOOST_TEST_MESSAGE("RollingBloomFilter got " << nHits << " false positives (~5 expected)");
    BOOST_CHECK(nHits < 100);

    // last-1000-entry, 0.01% false positive:
    CRollingBloomFilter rb2(1000, 0.001);
    for (int i = 0; i < DATASIZE; i++) {
        rb2.insert(data[i]);
    }
    // ... room for all of them:
    for (int i = 0; i < DATASIZE; i++) {
        BOOST_CHECK(rb2.contains(data[i]));
    }
}

BOOST_AUTO_TEST_SUITE_END()
