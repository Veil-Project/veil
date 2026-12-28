// Copyright (c) 2015-2019 The Bitcoin Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <pow.h>
#include <random.h>
#include <util/system.h>
#include <util/strencodings.h>
#include <crypto/randomx/randomx.h>
#include <test/test_veil.h>

#include <vector>

#include <boost/test/unit_test.hpp>

namespace {
struct RegtestingSetup : public BasicTestingSetup {
    RegtestingSetup() : BasicTestingSetup(CBaseChainParams::REGTEST) {}
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(pow_tests, BasicTestingSetup)

/* Test calculation of next difficulty target with no constraints applying */
BOOST_AUTO_TEST_CASE(get_next_work)
{
    const auto chainParams = CreateChainParams(CBaseChainParams::MAIN);
    int64_t nLastRetargetTime = 1261130161; // Block #30240
    CBlockIndex pindexLast;
    pindexLast.nHeight = 32255;
    pindexLast.nTime = 1262152739;  // Block #32255
    pindexLast.nBits = 0x1d00ffff;
    // Add test for DarkGravityWave
    //BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, chainParams->GetConsensus()), 0x1d00d86aU);
}

/* Test the constraint on the upper bound for next work */
BOOST_AUTO_TEST_CASE(get_next_work_pow_limit)
{
    const auto chainParams = CreateChainParams(CBaseChainParams::MAIN);
    int64_t nLastRetargetTime = 1231006505; // Block #0
    CBlockIndex pindexLast;
    pindexLast.nHeight = 2015;
    pindexLast.nTime = 1233061996;  // Block #2015
    pindexLast.nBits = 0x1d00ffff;
    // Add test for DarkGravityWave
    //BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, chainParams->GetConsensus()), 0x1d00ffffU);
}

/* Test the constraint on the lower bound for actual time taken */
BOOST_AUTO_TEST_CASE(get_next_work_lower_limit_actual)
{
    const auto chainParams = CreateChainParams(CBaseChainParams::MAIN);
    int64_t nLastRetargetTime = 1279008237; // Block #66528
    CBlockIndex pindexLast;
    pindexLast.nHeight = 68543;
    pindexLast.nTime = 1279297671;  // Block #68543
    pindexLast.nBits = 0x1c05a3f4;
    // Add test for DarkGravityWave
    //BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, chainParams->GetConsensus()), 0x1c0168fdU);
}

/* Test the constraint on the upper bound for actual time taken */
BOOST_AUTO_TEST_CASE(get_next_work_upper_limit_actual)
{
    const auto chainParams = CreateChainParams(CBaseChainParams::MAIN);
    int64_t nLastRetargetTime = 1263163443; // NOTE: Not an actual block time
    CBlockIndex pindexLast;
    pindexLast.nHeight = 46367;
    pindexLast.nTime = 1269211443;  // Block #46367
    pindexLast.nBits = 0x1c387f6f;
    // Add test for DarkGravityWave
    //BOOST_CHECK_EQUAL(CalculateNextWorkRequired(&pindexLast, nLastRetargetTime, chainParams->GetConsensus()), 0x1d00e1fdU);
}

/* The DGW running-average step is computed at 512-bit width: with 256-bit
 * arithmetic the intermediate sum wraps 2^256 once ~3 near-pow-limit (regtest)
 * targets are accumulated, so the "average" of three limit targets came out as
 * ~limit/3 (compact 0x202aaaa9 instead of 0x207fffff). */
/* Real Veil mainnet history, from the block explorer: height, proof-of-stake,
 * time and nBits. Heights 0-60 cover the first PoW retarget window and 1495-1600
 * the first PoS one. Both start at the 2^255 pow limit, where the 256-bit
 * target average in DGW_old wraps; the chain was built with that arithmetic,
 * so DGW_old has to reproduce these nBits exactly or an upgraded node can no
 * longer sync from genesis. */
struct MainnetBlock {
    int height;
    bool proof_of_stake;
    uint32_t time;
    uint32_t bits;
};
static const MainnetBlock MAINNET_HISTORY[] = {
    {0, false, 1540413025, 0x1e0ffff0},
    {1, false, 1546417841, 0x207fffff},
    {2, false, 1546417842, 0x207fffff},
    {3, false, 1546417842, 0x207fffff},
    {4, false, 1546417843, 0x207fffff},
    {5, false, 1546417843, 0x207fffff},
    {6, false, 1546417843, 0x207fffff},
    {7, false, 1546417843, 0x207fffff},
    {8, false, 1546417844, 0x207fffff},
    {9, false, 1546417844, 0x207fffff},
    {10, false, 1546417844, 0x207fffff},
    {11, false, 1546417844, 0x207fffff},
    {12, false, 1546417844, 0x207fffff},
    {13, false, 1546417844, 0x207fffff},
    {14, false, 1546417845, 0x207fffff},
    {15, false, 1546417845, 0x207fffff},
    {16, false, 1546417845, 0x207fffff},
    {17, false, 1546417845, 0x207fffff},
    {18, false, 1546417845, 0x207fffff},
    {19, false, 1546417845, 0x207fffff},
    {20, false, 1546417846, 0x207fffff},
    {21, false, 1546417846, 0x207fffff},
    {22, false, 1546417846, 0x207fffff},
    {23, false, 1546417846, 0x207fffff},
    {24, false, 1546417846, 0x207fffff},
    {25, false, 1546417846, 0x207fffff},
    {26, false, 1546417847, 0x207fffff},
    {27, false, 1546417847, 0x207fffff},
    {28, false, 1546417847, 0x207fffff},
    {29, false, 1546417847, 0x207fffff},
    {30, false, 1546417847, 0x1f123309},
    {31, false, 1546417866, 0x1e3371e0},
    {32, false, 1546417866, 0x1e34070d},
    {33, false, 1546417894, 0x1e349de3},
    {34, false, 1546417899, 0x1e353665},
    {35, false, 1546417907, 0x1e35d09a},
    {36, false, 1546417926, 0x1e366c85},
    {37, false, 1546417942, 0x1e370a2b},
    {38, false, 1546417942, 0x1e37a992},
    {39, false, 1546417947, 0x1e384abe},
    {40, false, 1546417947, 0x1e38edb5},
    {41, false, 1546417948, 0x1e39927b},
    {42, false, 1546417951, 0x1e3a3916},
    {43, false, 1546417957, 0x1e3ae18b},
    {44, false, 1546417960, 0x1e3b8bdf},
    {45, false, 1546417960, 0x1e3c3818},
    {46, false, 1546417962, 0x1e3ce63a},
    {47, false, 1546417963, 0x1e3d964c},
    {48, false, 1546417975, 0x1e3e4852},
    {49, false, 1546417977, 0x1e3efc53},
    {50, false, 1546417982, 0x1e3fb254},
    {51, false, 1546417983, 0x1e406a5b},
    {52, false, 1546417984, 0x1e41246d},
    {53, false, 1546417984, 0x1e41e090},
    {54, false, 1546417985, 0x1e429ecb},
    {55, false, 1546417993, 0x1e435f22},
    {56, false, 1546417993, 0x1e44219d},
    {57, false, 1546418000, 0x1e44e641},
    {58, false, 1546418003, 0x1e45ad14},
    {59, false, 1546418008, 0x1e46761d},
    {60, false, 1546418009, 0x1e474161},
    {1495, false, 1546567387, 0x1b277c59},
    {1496, false, 1546567400, 0x1b25e7dc},
    {1497, false, 1546567417, 0x1b244e32},
    {1498, false, 1546567472, 0x1b241d49},
    {1499, false, 1546567558, 0x1b2498e7},
    {1500, false, 1546567602, 0x1b246559},
    {1501, true, 1546567671, 0x207fffff},
    {1502, true, 1546567676, 0x207fffff},
    {1503, false, 1546567661, 0x1b245f4c},
    {1504, false, 1546567662, 0x1b22e76e},
    {1505, true, 1546567696, 0x207fffff},
    {1506, true, 1546567701, 0x207fffff},
    {1507, true, 1546567708, 0x207fffff},
    {1508, true, 1546567716, 0x207fffff},
    {1509, false, 1546567697, 0x1b22ac06},
    {1510, true, 1546567752, 0x207fffff},
    {1511, true, 1546567751, 0x207fffff},
    {1512, true, 1546567762, 0x207fffff},
    {1513, true, 1546567779, 0x207fffff},
    {1514, true, 1546567791, 0x207fffff},
    {1515, true, 1546567797, 0x207fffff},
    {1516, true, 1546567811, 0x207fffff},
    {1517, true, 1546567807, 0x207fffff},
    {1518, false, 1546567798, 0x1b22a4a2},
    {1519, false, 1546567805, 0x1b213408},
    {1520, true, 1546567865, 0x207fffff},
    {1521, true, 1546567873, 0x207fffff},
    {1522, true, 1546567873, 0x207fffff},
    {1523, true, 1546567888, 0x207fffff},
    {1524, true, 1546567902, 0x207fffff},
    {1525, true, 1546567911, 0x207fffff},
    {1526, true, 1546567904, 0x207fffff},
    {1527, true, 1546567925, 0x207fffff},
    {1528, true, 1546567938, 0x207fffff},
    {1529, true, 1546567950, 0x207fffff},
    {1530, true, 1546567971, 0x207fffff},
    {1531, true, 1546567975, 0x207fffff},
    {1532, true, 1546567976, 0x207fffff},
    {1533, true, 1546567987, 0x207fffff},
    {1534, true, 1546567994, 0x207fffff},
    {1535, true, 1546568008, 0x207fffff},
    {1536, true, 1546568014, 0x1f123401},
    {1537, true, 1546568030, 0x1e3374a2},
    {1538, true, 1546568039, 0x1e3409d7},
    {1539, true, 1546568060, 0x1e34a0b4},
    {1540, false, 1546568036, 0x1b242922},
    {1541, true, 1546568075, 0x1e35393f},
    {1542, true, 1546568089, 0x1e35d37b},
    {1543, false, 1546568081, 0x1b232f70},
    {1544, false, 1546568108, 0x1b219851},
    {1545, true, 1546568139, 0x1e366f6e},
    {1546, true, 1546568146, 0x1e370d1d},
    {1547, true, 1546568172, 0x1e37ac8c},
    {1548, true, 1546568176, 0x1e384dc1},
    {1549, true, 1546568178, 0x1e38f0c0},
    {1550, false, 1546568173, 0x1b21bfe9},
    {1551, false, 1546568235, 0x1b1ff6a5},
    {1552, true, 1546568283, 0x1e39958f},
    {1553, true, 1546568305, 0x1e3a3c33},
    {1554, false, 1546568291, 0x1b204f0b},
    {1555, true, 1546568325, 0x1e3ae4b1},
    {1556, true, 1546568320, 0x1e3b8f0e},
    {1557, true, 1546568352, 0x1e3c3b4f},
    {1558, true, 1546568375, 0x1e3ce97b},
    {1559, true, 1546568380, 0x1e3d9996},
    {1560, false, 1546568365, 0x1b1f2b05},
    {1561, true, 1546568406, 0x1e3e4ba6},
    {1562, true, 1546568412, 0x1e3effb0},
    {1563, true, 1546568402, 0x1e3fb5ba},
    {1564, true, 1546568415, 0x1e406dcb},
    {1565, true, 1546568445, 0x1e4127e7},
    {1566, true, 1546568446, 0x1e41e414},
    {1567, true, 1546568453, 0x1e42a258},
    {1568, true, 1546568459, 0x1e4362ba},
    {1569, false, 1546568443, 0x1b1df294},
    {1570, true, 1546568478, 0x1e44253f},
    {1571, true, 1546568481, 0x1e44e9ed},
    {1572, false, 1546568469, 0x1b1b64f1},
    {1573, true, 1546568504, 0x1e45b0cb},
    {1574, true, 1546568518, 0x1e4679de},
    {1575, true, 1546568530, 0x1e47452d},
    {1576, false, 1546568517, 0x1b196cfa},
    {1577, true, 1546568544, 0x1e1448c7},
    {1578, true, 1546568576, 0x1e13f01d},
    {1579, true, 1546568598, 0x1e1394ce},
    {1580, true, 1546568609, 0x1e1336cf},
    {1581, true, 1546568625, 0x1e12d612},
    {1582, true, 1546568627, 0x1e12728b},
    {1583, false, 1546568614, 0x1b17a1a1},
    {1584, true, 1546568641, 0x1e120c2d},
    {1585, true, 1546568635, 0x1e11a2ec},
    {1586, true, 1546568639, 0x1e1136ba},
    {1587, true, 1546568655, 0x1e10c789},
    {1588, true, 1546568687, 0x1e10554d},
    {1589, true, 1546568687, 0x1e0fdff7},
    {1590, true, 1546568705, 0x1e0f6779},
    {1591, true, 1546568711, 0x1e0eebc5},
    {1592, false, 1546568707, 0x1b154a81},
    {1593, true, 1546568739, 0x1e0e6ccd},
    {1594, true, 1546568745, 0x1e0dea82},
    {1595, true, 1546568751, 0x1e0d64d4},
    {1596, true, 1546568763, 0x1e0cdbb6},
    {1597, false, 1546568745, 0x1b13d9b1},
    {1598, true, 1546568767, 0x1e0c4f17},
    {1599, true, 1546568784, 0x1e0bbee7},
    {1600, true, 1546568785, 0x1e0b2b18},
};

BOOST_AUTO_TEST_CASE(dgw_old_mainnet_history)
{
    const Consensus::Params& params = Params().GetConsensus();
    const size_t n = sizeof(MAINNET_HISTORY) / sizeof(MAINNET_HISTORY[0]);
    std::vector<CBlockIndex> chain(n);
    for (size_t i = 0; i < n; i++) {
        chain[i].pprev = i ? &chain[i - 1] : nullptr;
        chain[i].nHeight = MAINNET_HISTORY[i].height;
        chain[i].nVersion = 0x20000000;
        chain[i].fProofOfStake = MAINNET_HISTORY[i].proof_of_stake;
        chain[i].nTime = MAINNET_HISTORY[i].time;
        chain[i].nBits = MAINNET_HISTORY[i].bits;
    }

    int checked_pow = 0, checked_pos = 0;
    for (size_t i = 1; i < n; i++) {
        const MainnetBlock& block = MAINNET_HISTORY[i];
        // The table skips heights 61-1494, so only the first window's PoW
        // blocks and the second window's PoS blocks (whose PoW predecessors
        // DGW skips) have their full history here.
        if (block.height != chain[i - 1].nHeight + 1) continue;
        if (block.height > 60 && !block.proof_of_stake) continue;
        const unsigned int bits = GetNextWorkRequired(&chain[i - 1], nullptr, params, block.proof_of_stake, 0);
        BOOST_CHECK_MESSAGE(bits == block.bits, strprintf("height %d: got %08x, mainnet has %08x", block.height, bits, block.bits));
        (block.proof_of_stake ? checked_pos : checked_pow)++;
    }
    BOOST_CHECK_EQUAL(checked_pow, 60);
    BOOST_CHECK(checked_pos >= 80);
}

BOOST_AUTO_TEST_CASE(dgw_target_avg_step)
{
    const arith_uint256 bnLimit("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");

    // The former 256-bit evaluation wraps for near-limit targets...
    BOOST_CHECK((bnLimit * 2u + bnLimit) / 3 != bnLimit);

    // ...while the average of identical targets must be that target, at every count
    arith_uint256 bnAvg = 0;
    for (unsigned int nCount = 0; nCount < 60; nCount++) {
        bnAvg = DgwTargetAvgStep(bnAvg, nCount, bnLimit);
        BOOST_CHECK(bnAvg == bnLimit);
    }

    // Bit-identical to the former 256-bit evaluation whenever that does not wrap
    arith_uint256 bnTarget = arith_uint256().SetCompact(0x1b0404cb);
    bnAvg = 0;
    for (unsigned int nCount = 0; nCount < 60; nCount++) {
        const arith_uint256 bnExpected = (bnAvg * nCount + bnTarget) / (nCount + 1);
        bnAvg = DgwTargetAvgStep(bnAvg, nCount, bnTarget);
        BOOST_CHECK(bnAvg == bnExpected);
        bnTarget += bnTarget / 5 + nCount; // drift upward, staying far below the wrap range
    }
}

/* A regtest sha256d chain mined at the pow limit must keep requiring the pow
 * limit; the wrapped 256-bit average used to demand ~3x the work instead. */
BOOST_FIXTURE_TEST_CASE(dgw_at_regtest_pow_limit, RegtestingSetup)
{
    const Consensus::Params& params = Params().GetConsensus();
    const unsigned int nLimitBits = UintToArith256(params.powLimitSha256).GetCompact();
    const int64_t nSpacing = params.nSha256DTargetSpacing;
    const int64_t nStart = Params().PowUpdateTimestamp();

    // One more block than DGW averages over, so the whole window is sha256d
    // blocks at the pow limit. Blocks arrive slower than the target spacing
    // (except the newest, which is on time, so sha256d is not overdue): DGW
    // then wants difficulty to drop, which the pow limit caps, so anything
    // below the limit exposes a corrupted average.
    std::vector<CBlockIndex> blocks(params.nDgwPastBlocks + 1);
    for (size_t i = 0; i < blocks.size(); i++) {
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].nHeight = i;
        blocks[i].nVersion = CBlockHeader::SHA256D_BLOCK;
        blocks[i].nBits = nLimitBits;
        blocks[i].nTime = nStart + i * 2 * nSpacing;
    }
    blocks.back().nTime = blocks[blocks.size() - 2].nTime + nSpacing;

    BOOST_CHECK_EQUAL(DarkGravityWave(&blocks.back(), params, false, CBlockHeader::SHA256D_BLOCK), nLimitBits);
}

BOOST_AUTO_TEST_CASE(GetBlockProofEquivalentTime_test)
{
    const auto chainParams = CreateChainParams(CBaseChainParams::MAIN);
    std::vector<CBlockIndex> blocks(10000);
    for (int i = 0; i < 10000; i++) {
        blocks[i].pprev = i ? &blocks[i - 1] : nullptr;
        blocks[i].nHeight = i;
        blocks[i].nTime = 1269211443 + i * chainParams->GetConsensus().nPowTargetSpacing;
        blocks[i].nBits = 0x207fffff; /* target 0x7fffff000... */
        blocks[i].nChainWork = i ? blocks[i - 1].nChainWork + GetBlockProof(blocks[i - 1]) : arith_uint256(0);
    }

    for (int j = 0; j < 1000; j++) {
        CBlockIndex *p1 = &blocks[InsecureRandRange(10000)];
        CBlockIndex *p2 = &blocks[InsecureRandRange(10000)];
        CBlockIndex *p3 = &blocks[InsecureRandRange(10000)];

        int64_t tdiff = GetBlockProofEquivalentTime(*p1, *p2, *p3, chainParams->GetConsensus());
        BOOST_CHECK_EQUAL(tdiff, p1->GetBlockTime() - p2->GetBlockTime());
    }
}


// RandomXHashToUint256 was optimised from a hex-string round-trip to a direct
// little-endian byte reversal. The same function is on the block validation
// path (CheckRandomXProofOfWork), so any change in its output would fork the
// chain. This locks the optimised result to the original for the full input
// range, including the all-zero, all-ones and patterned edges.
BOOST_AUTO_TEST_CASE(randomx_hash_to_uint256_byte_identical)
{
    // Reference implementation: exactly the pre-optimisation body.
    auto reference = [](const char* p) {
        std::vector<unsigned char> vec;
        for (int i = 0; i < RANDOMX_HASH_SIZE; i++)
            vec.push_back(p[i]);
        return uint256S(HexStr(vec.begin(), vec.end()));
    };

    FastRandomContext rng(true);
    char buf[RANDOMX_HASH_SIZE];
    for (int t = 0; t < 8192; t++) {
        for (int i = 0; i < RANDOMX_HASH_SIZE; i++) {
            switch (t % 4) {
                case 0:  buf[i] = char(0x00); break;
                case 1:  buf[i] = char(0xff); break;
                case 2:  buf[i] = char(i);    break;
                default: buf[i] = char(rng.randbits(8)); break;
            }
        }
        BOOST_CHECK(RandomXHashToUint256(buf) == reference(buf));
    }
}

BOOST_AUTO_TEST_SUITE_END()
