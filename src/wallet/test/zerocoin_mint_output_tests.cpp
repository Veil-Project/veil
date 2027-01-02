// Copyright (c) 2026 The Veil developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/test/wallet_test_fixture.h>

#include <chainparams.h>
#include <key.h>
#include <libzerocoin/Coin.h>
#include <wallet/deterministicmint.h>
#include <script/script.h>
#include <uint256.h>
#include <veil/zerocoin/zchain.h>
#include <veil/zerocoin/zwallet.h>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(zerocoin_mint_output_tests, WalletTestingSetup)

static CScript MintScript(const libzerocoin::PublicCoin& pub)
{
    // Built the way CWallet::CreateZOutPut builds it.
    return CScript() << OP_ZEROCOINMINT << pub.getValue().getvch().size() << pub.getValue().getvch();
}

static bool ParsesBack(const CTxOut& out, const CBigNum& bnValue)
{
    libzerocoin::PublicCoin parsed(Params().Zerocoin_Params());
    return TxOutToPublicCoin(out, parsed) && parsed.getValue() == bnValue;
}

// About 1 in 200 pubcoins serializes to 127 bytes. Its mint script then encodes
// the length in one byte fewer, and TxOutToPublicCoin, which every node uses to
// read a mint (CheckZerocoinMint), takes the value from a fixed offset and
// misreads it. Such a mint can never be accepted, so the wallet must not make
// one: CreateZOutPut skips that deterministic count and uses the next.
BOOST_AUTO_TEST_CASE(create_zoutput_skips_mints_other_nodes_would_misread)
{
    // As in zerocoin_implementation_tests/deterministic_tests: the CzWallet
    // constructor derives a master seed from the wallet's HD seed, and
    // SetMasterSeed then points it at a fixed one, so the counts below are the
    // same on every run.
    CWallet wallet("zmint", WalletDatabase::CreateDummy());
    wallet.SetHDSeed(wallet.GenerateNewSeed());
    CzWallet zWallet(&wallet);
    CzWallet* zwallet = &zWallet;
    uint256 seedMaster("3a1947364362e2e7c073b386869c89c905c0cf462448ffd6c2021bd03ce689f6");
    CKey keySeed;
    keySeed.Set(seedMaster.begin(), true);
    zwallet->SetMasterSeed(keySeed, true);
    wallet.setZWallet(zwallet);

    const auto denom = libzerocoin::CoinDenomination::ZQ_TEN;

    // Find the first count whose coin the plain script would misread.
    uint32_t nBadCount = 0;
    for (uint32_t n = 1; n <= 1000 && !nBadCount; n++) {
        libzerocoin::PrivateCoin coin(Params().Zerocoin_Params(), denom, false);
        CDeterministicMint dMint;
        zwallet->GenerateMint(zwallet->GetMasterSeedID(), n, denom, coin, dMint);
        const libzerocoin::PublicCoin pub = coin.getPublicCoin();
        if (!ParsesBack(CTxOut(libzerocoin::ZerocoinDenominationToAmount(denom), MintScript(pub)), pub.getValue()))
            nBadCount = n;
    }
    BOOST_REQUIRE_MESSAGE(nBadCount, "no misread coin in the first 1000 counts of the test seed");

    // Mint up to and past that count. Every output must read back as its own
    // pubcoin, and none may come from the bad count.
    int nCount = 0, nLastGenerated = 0;
    zwallet->GetState(nCount, nLastGenerated);
    while (static_cast<uint32_t>(nCount) <= nBadCount) {
        CTxOut out;
        CDeterministicMint dMint;
        BOOST_REQUIRE(wallet.CreateZOutPut(denom, out, dMint));
        BOOST_CHECK(dMint.GetCount() != nBadCount);

        libzerocoin::PrivateCoin coin(Params().Zerocoin_Params(), denom, false);
        CDeterministicMint dMintCheck;
        zwallet->GenerateMint(zwallet->GetMasterSeedID(), dMint.GetCount(), denom, coin, dMintCheck);
        BOOST_CHECK_MESSAGE(ParsesBack(out, coin.getPublicCoin().getValue()),
                            "mint output for count " << dMint.GetCount() << " does not read back");
        zwallet->GetState(nCount, nLastGenerated);
    }
}

// SeedToZerocoin picks a coin with IsValidCoinValue, and every node checks it
// with PublicCoin::validate. They must agree, or a deterministic count could
// give a coin the wallet can never use. The cases where they used to differ (a
// prime exactly at minCoinValue, or a composite that passes the default
// primality rounds but not zkp_iterations) can't be constructed, so this checks
// the boundaries and a real coin rather than reproducing the old difference.
BOOST_AUTO_TEST_CASE(seed_coin_check_matches_validate)
{
    const libzerocoin::ZerocoinParams* params = Params().Zerocoin_Params();
    const CBigNum& bnMin = params->accumulatorParams.minCoinValue;
    const CBigNum& bnMax = params->accumulatorParams.maxCoinValue;

    BOOST_CHECK(!IsValidCoinValue(bnMin));
    BOOST_CHECK(!IsValidCoinValue(bnMax + 1));

    libzerocoin::PrivateCoin priv(params, libzerocoin::CoinDenomination::ZQ_TEN, true);
    const CBigNum bnGood = priv.getPublicCoin().getValue();
    BOOST_CHECK(priv.getPublicCoin().validate());
    BOOST_CHECK(IsValidCoinValue(bnGood));
    BOOST_CHECK(!IsValidCoinValue(bnGood + 1)); // even, so composite
}

BOOST_AUTO_TEST_SUITE_END()
