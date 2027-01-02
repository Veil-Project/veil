// Copyright (c) 2017-2019 The PIVX developers
// Copyright (c) 2026 The Veil developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Tests for Veil's zerocoin denominations: 10, 100, 1,000 and 10,000 coins.
//
// This file came from PIVX, whose tests were written for PIVX's denominations
// (1, 5, 10, 50, 100, 500, 1,000 and 5,000) and had all been commented out, so
// the suite ran no test cases. They are replaced here by tests of Veil's own
// denomination list and conversion functions.

#include "amount.h"
#include "libzerocoin/Denominations.h"
#include "test/test_veil.h"

#include <boost/test/unit_test.hpp>

using namespace libzerocoin;

BOOST_FIXTURE_TEST_SUITE(zerocoin_denom_tests, BasicTestingSetup)

// Veil's denominations, smallest first, with their values in whole coins.
static const std::vector<std::pair<CoinDenomination, int64_t>> VEIL_DENOMS = {
    {ZQ_TEN, 10},
    {ZQ_ONE_HUNDRED, 100},
    {ZQ_ONE_THOUSAND, 1000},
    {ZQ_TEN_THOUSAND, 10000},
};

BOOST_AUTO_TEST_CASE(denomination_list_test)
{
    // zerocoinDenomList must list exactly Veil's denominations, smallest first:
    // AmountToClosestDenomination depends on that order.
    BOOST_REQUIRE_EQUAL(zerocoinDenomList.size(), VEIL_DENOMS.size());
    for (size_t i = 0; i < VEIL_DENOMS.size(); i++) {
        BOOST_CHECK_EQUAL(zerocoinDenomList[i], VEIL_DENOMS[i].first);
        if (i > 0)
            BOOST_CHECK(zerocoinDenomList[i - 1] < zerocoinDenomList[i]);
    }
}

BOOST_AUTO_TEST_CASE(denomination_to_value_test)
{
    for (const auto& d : VEIL_DENOMS) {
        BOOST_CHECK_EQUAL(ZerocoinDenominationToInt(d.first), d.second);
        BOOST_CHECK_EQUAL(ZerocoinDenominationToAmount(d.first), d.second * COIN);
    }
    // ZQ_ERROR has no value.
    BOOST_CHECK_EQUAL(ZerocoinDenominationToInt(ZQ_ERROR), 0);
    BOOST_CHECK_EQUAL(ZerocoinDenominationToAmount(ZQ_ERROR), 0);
}

BOOST_AUTO_TEST_CASE(amount_to_denomination_test)
{
    // Every denomination round-trips through whole coins and through amounts.
    for (const auto& d : VEIL_DENOMS) {
        BOOST_CHECK_EQUAL(IntToZerocoinDenomination(d.second), d.first);
        BOOST_CHECK_EQUAL(AmountToZerocoinDenomination(d.second * COIN), d.first);
        BOOST_CHECK_EQUAL(AmountToZerocoinDenomination(ZerocoinDenominationToAmount(d.first)), d.first);
    }

    // Values that are not a denomination, including PIVX's that Veil doesn't have.
    for (int64_t coins : {0, 1, 5, 9, 11, 50, 99, 500, 5000, 9999, 10001, 100000}) {
        BOOST_CHECK_MESSAGE(IntToZerocoinDenomination(coins) == ZQ_ERROR, coins << " coins is not a denomination");
        BOOST_CHECK_MESSAGE(AmountToZerocoinDenomination(coins * COIN) == ZQ_ERROR, coins << " coins is not a denomination");
    }

    // An amount must be a whole number of coins: a denomination plus or minus a
    // single satoshi is not a denomination.
    for (const auto& d : VEIL_DENOMS) {
        BOOST_CHECK_EQUAL(AmountToZerocoinDenomination(d.second * COIN + 1), ZQ_ERROR);
        BOOST_CHECK_EQUAL(AmountToZerocoinDenomination(d.second * COIN - 1), ZQ_ERROR);
    }
    BOOST_CHECK_EQUAL(AmountToZerocoinDenomination(1), ZQ_ERROR);
    BOOST_CHECK_EQUAL(AmountToZerocoinDenomination(-10 * COIN), ZQ_ERROR);
}

BOOST_AUTO_TEST_CASE(amount_to_closest_denomination_test)
{
    // The largest denomination that fits in the amount, which is what the wallet
    // mints first when it splits an amount into zerocoins.
    struct Case { CAmount amount; CoinDenomination expected; };
    const std::vector<Case> cases = {
        {10 * COIN, ZQ_TEN},
        {10 * COIN + COIN / 2, ZQ_TEN},
        {99 * COIN, ZQ_TEN},
        {100 * COIN, ZQ_ONE_HUNDRED},
        {101 * COIN, ZQ_ONE_HUNDRED},
        {999 * COIN, ZQ_ONE_HUNDRED},
        {1000 * COIN, ZQ_ONE_THOUSAND},
        {9999 * COIN, ZQ_ONE_THOUSAND},
        {10000 * COIN, ZQ_TEN_THOUSAND},
        {123456 * COIN, ZQ_TEN_THOUSAND}, // above the largest: the largest
    };
    for (const Case& c : cases) {
        CAmount nRemaining = -1;
        BOOST_CHECK_MESSAGE(AmountToClosestDenomination(c.amount, nRemaining) == c.expected,
                            "closest denomination for " << c.amount << " satoshis");
    }

    // Below the smallest denomination there is nothing to mint.
    for (CAmount amount : {CAmount(0), CAmount(1), 9 * COIN, 10 * COIN - 1}) {
        CAmount nRemaining = -1;
        BOOST_CHECK_MESSAGE(AmountToClosestDenomination(amount, nRemaining) == ZQ_ERROR,
                            amount << " satoshis is below the smallest denomination");
    }
}

BOOST_AUTO_TEST_SUITE_END()
