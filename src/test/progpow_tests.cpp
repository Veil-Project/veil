// Copyright (c) 2019 Veil developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.


#include <test/test_veil.h>

#include <boost/test/unit_test.hpp>

#include <crypto/ethash/lib/ethash/endianness.hpp>
#include <crypto/ethash/include/ethash/progpow.hpp>

#include "crypto/ethash/helpers.hpp"
#include "crypto/ethash/progpow_test_vectors.hpp"

#include <arith_uint256.h>
#include <chainparams.h>
#include <uint256.h>

#include <array>

BOOST_FIXTURE_TEST_SUITE(progpow_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(progpow_l1_cache)
{
    auto& context = get_ethash_epoch_context_0();

    constexpr auto test_size = 20;
    std::array<uint32_t, test_size> cache_slice;
    for (size_t i = 0; i < cache_slice.size(); ++i)
    cache_slice[i] = ethash::le::uint32(context.l1_cache[i]);

    const std::array<uint32_t, test_size> expected{
            {2492749011, 430724829, 2029256771, 3095580433, 3583790154, 3025086503,
                    805985885, 4121693337, 2320382801, 3763444918, 1006127899, 1480743010,
                    2592936015, 2598973744, 3038068233, 2754267228, 2867798800, 2342573634,
                    467767296, 246004123}};
    int i = 0;
    for (auto item : cache_slice) {
        BOOST_CHECK(item == expected[i]);
        i++;
    }
}

BOOST_AUTO_TEST_CASE(progpow_hash_empty)
{
    auto& context = get_ethash_epoch_context_0();

    const auto result = progpow::hash(context, 0, {}, 0);
    const auto mix_hex = "4b201dfe81d337a037b2533266a2e62d14f6f6f30242aa4d3c5186259ba1f667";
    const auto final_hex = "10ebe85e03e26ffc49f3520fea29c39a3644cd8edb77c317be783d487a873ef5";
    BOOST_CHECK_EQUAL(to_hex(result.mix_hash), mix_hex);
    BOOST_CHECK_EQUAL(to_hex(result.final_hash), final_hex);
}

BOOST_AUTO_TEST_CASE(progpow_hash_30000)
{
        const int block_number = 30000;
        const auto header =
        to_hash256("ffeeddccbbaa9988776655443322110000112233445566778899aabbccddeeff");
        const uint64_t nonce = 0x123456789abcdef0;

        auto context = ethash::create_epoch_context(ethash::get_epoch_number(block_number));

        const auto result = progpow::hash(*context, block_number, header, nonce);
        const auto mix_hex = "d36a2bab20dafb5c129bf4aeadcf347667ab4bf051ef9c242c7017cc0c6601fc";
        const auto final_hex = "20735b26774008bc93d96c20a08bcb65c192f2732f2df8eaf54a637edc275e8b";
        BOOST_CHECK_EQUAL(to_hex(result.mix_hash), mix_hex);
        BOOST_CHECK_EQUAL(to_hex(result.final_hash), final_hex);
}

BOOST_AUTO_TEST_CASE(progpow_hash_and_verify)
{
    ethash::epoch_context_ptr context{nullptr, nullptr};

    for (auto& t : progpow_hash_test_cases)
    {
        const auto epoch_number = ethash::get_epoch_number(t.block_number);
        if (!context || context->epoch_number != epoch_number)
            context = ethash::create_epoch_context(epoch_number);

        const auto header_hash = to_hash256(t.header_hash_hex);
        const auto nonce = std::stoull(t.nonce_hex, nullptr, 16);
        const auto result = progpow::hash(*context, t.block_number, header_hash, nonce);

        BOOST_CHECK_EQUAL(to_hex(result.mix_hash), t.mix_hash_hex);
        BOOST_CHECK_EQUAL(to_hex(result.final_hash), t.final_hash_hex);

        auto success = progpow::verify(
                *context, t.block_number, header_hash, result.mix_hash, nonce, result.final_hash);
        BOOST_CHECK(success);

        auto lower_boundary = result.final_hash;
        --lower_boundary.bytes[31];
        auto final_failure = progpow::verify(
                *context, t.block_number, header_hash, result.mix_hash, nonce, lower_boundary);
        BOOST_CHECK(!final_failure);

        auto different_mix = result.mix_hash;
        ++different_mix.bytes[7];
        auto mix_failure = progpow::verify(
                *context, t.block_number, header_hash, different_mix, nonce, result.final_hash);
        BOOST_CHECK(!mix_failure);
    }
}

BOOST_AUTO_TEST_CASE(progpow_search)
{
    auto ctxp = ethash::create_epoch_context_full(0);
    auto& ctx = *ctxp;
    auto& ctxl = reinterpret_cast<const ethash::epoch_context&>(ctx);

    auto boundary = to_hash256("00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    auto sr = progpow::search(ctx, 0, {}, boundary, 100, 100);
    auto srl = progpow::search_light(ctxl, 0, {}, boundary, 100, 100);

    BOOST_CHECK(sr.mix_hash == ethash::hash256{});
    BOOST_CHECK(sr.final_hash == ethash::hash256{});
    BOOST_CHECK(sr.nonce == 0x0);
    BOOST_CHECK(sr.mix_hash == srl.mix_hash);
    BOOST_CHECK(sr.final_hash == srl.final_hash);
    BOOST_CHECK(sr.nonce == srl.nonce);

    // Switch it to a different starting nonce and find another solution
    // Veil config: first solution under this boundary is nonce 265 (next: 1110),
    // so [100,200) above has no solution and [200,300) finds one.
    sr = progpow::search(ctx, 0, {}, boundary, 200, 100);
    srl = progpow::search_light(ctxl, 0, {}, boundary, 200, 100);

    BOOST_CHECK(sr.mix_hash != ethash::hash256{});
    BOOST_CHECK(sr.final_hash != ethash::hash256{});
    BOOST_CHECK(sr.nonce == 265);
    BOOST_CHECK(sr.mix_hash == srl.mix_hash);
    BOOST_CHECK(sr.final_hash == srl.final_hash);
    BOOST_CHECK(sr.nonce == srl.nonce);

    auto r = progpow::hash(ctx, 0, {}, 265);
    BOOST_CHECK(sr.final_hash == r.final_hash);
    BOOST_CHECK(sr.mix_hash == r.mix_hash);
}


BOOST_AUTO_TEST_CASE(progpow_veil_header)
{
    CBlockHeader header;
    header.SetNull();
    header.nVersion = 0x20000000UL;
    header.nVersion |= CBlockHeader::PROGPOW_BLOCK;
    header.hashPrevBlock = uint256S("aabbcceeffaabbcceeffaabbcceeffaabbcceeffaabbcceeffaabbcceeffaabb");
    header.hashVeilData = uint256S("0011223344556677889900112233445566778899001122334455667788990011");
    header.nTime = 1571415021;
    header.nNonce64 = 17207;
    header.nBits = 0x1e008eb5;
    header.nHeight = 25000;

    const auto epoch_number = ethash::get_epoch_number(header.nHeight);
    auto ctxp = ethash::create_epoch_context_full(epoch_number);
    auto& ctx = *ctxp;
    auto& ctxl = reinterpret_cast<const ethash::epoch_context&>(ctx);

    uint256 nHeaderHash = header.GetProgPowHeaderHash();

    const auto header_hash = to_hash256(nHeaderHash.GetHex());
    const auto result = progpow::hash(ctx, header.nHeight, header_hash, header.nNonce64);

    BOOST_CHECK(result.mix_hash == to_hash256("4086f8a6870bc0837ea5fd6657496b16668809a1b9501cb1ff3410cd3e2d3797"));
    BOOST_CHECK(result.final_hash == to_hash256("0003ea5c65444b4ee40c69cb9bd56275af180833976ada30494af305f658d489"));

    auto boundary = to_hash256("000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    auto sr = progpow::search(ctx, header.nHeight, header_hash, boundary, 17200, 100);

    BOOST_CHECK(sr.solution_found);

    auto success = progpow::verify(ctxl, header.nHeight, header_hash, result.mix_hash, sr.nonce, result.final_hash);
    BOOST_CHECK(success);

    BOOST_CHECK(result.mix_hash == sr.mix_hash);
    BOOST_CHECK(result.final_hash == sr.final_hash);
}




// The wallet miner searches ProgPow with progpow::search_light against
// boundary = to_hash256(ArithToUint256(target - 1).GetHex()). It needs target-1
// because Veil's CheckProofOfWork accepts hash < target (strict), while the
// ethash searcher accepts hash <= boundary. A found block is only accepted if
// CheckProofOfWork passes on that nonce, so the searcher's accept set must equal
// the validator's exactly, through the same uint256 <-> hash256 byte order the
// miner uses. Verify that over a range of nonces with a real light context.
BOOST_AUTO_TEST_CASE(progpow_search_boundary_matches_validator)
{
    auto& context = get_ethash_epoch_context_0();
    const int block_number = 0;

    // Loose target: about one hash in sixteen qualifies, so the searched range
    // has both accepts and rejects and a solution is found quickly.
    arith_uint256 bnTarget = UintToArith256(uint256S(
        "1000000000000000000000000000000000000000000000000000000000000000"));
    const auto boundary = to_hash256(ArithToUint256(bnTarget - 1).GetHex());

    const ethash::hash256 header_hash =
        to_hash256("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");

    // The validator's accept test, exactly as ProgPowHash + CheckProofOfWork do it.
    auto validatorAccepts = [&](uint64_t nonce) {
        const auto r = progpow::hash(context, block_number, header_hash, nonce);
        return UintToArith256(uint256S(to_hex(r.final_hash))) < bnTarget;
    };

    const uint64_t start = 0, count = 1024;
    auto res = progpow::search_light(context, block_number, header_hash, boundary, start, count);

    if (res.solution_found) {
        // The found nonce must pass the validator...
        BOOST_CHECK(validatorAccepts(res.nonce));
        // ...and the search must not have skipped an earlier valid nonce.
        for (uint64_t n = start; n < res.nonce; n++)
            BOOST_CHECK(!validatorAccepts(n));
    } else {
        // Nothing found means no nonce in the range may pass the validator.
        for (uint64_t n = start; n < start + count; n++)
            BOOST_CHECK(!validatorAccepts(n));
    }
    // With this target a solution is expected within the range.
    BOOST_CHECK(res.solution_found);
}

// Veil mainnet ProgPow blocks, as an independent check of the hash. Every other
// vector in this file was produced by this same library, so on its own it can only
// show the code hasn't changed, not that it's right. These blocks were mined by
// external GPU miners and accepted by the network: the miner chose the nonce and
// supplied the mix hash in the header, so this library reproducing that mix hash,
// and a final hash under the block's target, shows it computes the same ProgPow as
// the miners do. The blocks cover the original epochs (length ETHASH_EPOCH_LENGTH),
// the last blocks before the DAG size reduction at height 2,100,000 (#1014), the
// restart at epoch 0 after it, and later epochs of the new length.
// Fields: height, epoch, ProgPow header hash (GetProgPowHeaderHash), nNonce64, nBits,
// the header's mixHash, the block's ProgPow hash. Taken from
// https://explorer.veil-project.com (getblock fields of the same names).
struct mainnet_progpow_block
{
    int height;
    int epoch;
    const char* header_hash_hex;
    uint64_t nonce;
    uint32_t bits;
    const char* mix_hash_hex;
    const char* final_hash_hex;
};

static const mainnet_progpow_block mainnet_progpow_blocks[] = {
        {1500001, 271, "14d2d08874e2c24ef7a6af925cfda0cd8475f48435f601d53e4d53547addcf95", 0x7b8a767cc455ee23ULL, 0x1c0430a5,
                "819dbe94f6ce88ce6d68e661654ad6afc90eb0dd6a95db09b8b056e6e6483851",
                "00000000004d480eaafa628a58a193101716886b2e3043fc5eefdf20248b41e5"},
        {2099001, 379, "6a0e27c83afca94f339b69544405a22c806d75c23fc61c05456e92414f4691c4", 0x2c3a00004f0abd9aULL, 0x1c035760,
                "a09ab1e3a8266e75358fb401787e407bdfc0a302c7e9699d07c04b75a85966ba",
                "0000000002558d25f767277cb69fb46498524e5b2877ee1ba578e00e7acd9d6a"},
        {2099999, 380, "f9940e6f5566e317ae4341e5ef7a35c998bbda1380e67365ed38420a99c6479e", 0xb589c00023dd196bULL, 0x1c03d3c3,
                "e2b83da893c9f05fbae6cd676a084f3d0169087222c2a30b1c8f843f580ab1dc",
                "000000000222a4e6c057405d9d6493b2f1144ff917ed9a54d3aed3a8a42bb540"},
        {2100085, 0, "03482cefb88ace98031bed497c39096ebba57af3b930cb172b40f6ae395b36a2", 0xf1b88e392db7c484ULL, 0x1c06ee73,
                "134264c6ffac5f196527a8bec47fbcfb13a708ddd8a8e9028c41591a1fa8b99e",
                "0000000003716f6e2e803f75f9b377b68739bb9bffefe46d359993c7a8aff4a7"},
        {2500002, 48, "4d361cb5a35d2a215f5be987624c6dc162a1603e0033fc03bbc23dc14bc0eab4", 0x622400028485a978ULL, 0x1c099e63,
                "ed7649eeea43c92dc2b4600f5fa8b1ec5805ed0bc5d3d8c71786f775d9ed0012",
                "00000000091aefd79e88eca2b458e4a5989d3ef0919c37ec1a72e69498467025"},
        {3000000, 110, "152fee5535d27f46f381e17f7a28764e6456a9e66b974062360f87b1fc7aa3b1", 0x5ebe00000949f66bULL, 0x1c0aae91,
                "bfdbd55cafe8afb74f8d56e202c5914120ff01561fec908ca1ac838e90c717e5",
                "0000000004d2a44e6b7f12fd2b296162d55e87a6c6c959b446864bbb49ea0c30"},
        {4000004, 232, "f130601194e4a6e2e4ea4fcc948b2b58159a3fcbd0f92dcb66216352a5deb8b3", 0x94700000090b945eULL, 0x1c24d1af,
                "edd618cc743e3724faa2627205416db759e138d8e983ae2b0c1d24717581434d",
                "000000001d188c6df0aa9e931451cf89aded2d5f8eb5060b3977d4b705626ca1"},
        {4149001, 250, "9743f992e9b4976065013a6b9dbb03b21222066f4844a44a13cc5f7d444dc928", 0x5ca8999ac34fca66ULL, 0x1c2a399e,
                "6892fa63cf9beb59f0d2101fd8b9f987b730add5fe0a2ea9bf172f6da38898b8",
                "0000000028bb2502f02e0b30c6c6c3d94ff1603e480f5812405c6813dc724dae"},
};

BOOST_AUTO_TEST_CASE(progpow_veil_mainnet_blocks)
{
    SelectParams(CBaseChainParams::MAIN);
    BOOST_REQUIRE_EQUAL(Params().HeightProgPowDAGSizeReduction(), 2100000);

    for (const auto& b : mainnet_progpow_blocks) {
        BOOST_TEST_CONTEXT("mainnet block " << b.height) {
            // The consensus code's epoch for this height, including the reset to epoch 0
            // at the DAG size reduction.
            const int epoch = Params().GetProgPowEpochNumber(b.height);
            BOOST_CHECK_EQUAL(epoch, b.epoch);

            const auto context = ethash::create_epoch_context(epoch);
            BOOST_REQUIRE(context);

            const auto header_hash = to_hash256(b.header_hash_hex);
            const auto result = progpow::hash(*context, b.height, header_hash, b.nonce);

            // The miner's mix hash, from the block header.
            BOOST_CHECK_EQUAL(to_hex(result.mix_hash), b.mix_hash_hex);
            BOOST_CHECK_EQUAL(to_hex(result.final_hash), b.final_hash_hex);

            // The block's proof of work holds, as CheckProofOfWork tests it (hash < target).
            arith_uint256 target;
            bool negative, overflow;
            target.SetCompact(b.bits, &negative, &overflow);
            BOOST_CHECK(!negative && !overflow && target != 0);
            BOOST_CHECK(UintToArith256(uint256S(to_hex(result.final_hash))) < target);

            // And progpow::verify agrees with the header's mix hash.
            BOOST_CHECK(progpow::verify(*context, b.height, header_hash, to_hash256(b.mix_hash_hex), b.nonce,
                                        to_hash256(ArithToUint256(target - 1).GetHex())));
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
