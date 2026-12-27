// Copyright (c) 2016-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_TEST_WALLET_TEST_FIXTURE_H
#define BITCOIN_WALLET_TEST_WALLET_TEST_FIXTURE_H

#include <test/test_veil.h>

#include <wallet/wallet.h>

#include <memory>

/** Testing setup and teardown for wallet.
 */
struct WalletTestingSetup: public TestingSetup {
    explicit WalletTestingSetup(const std::string& chainName = CBaseChainParams::MAIN);
    ~WalletTestingSetup();

    CWallet m_wallet;
};

/** A test wallet wired up the way CWallet::CreateWalletFromFile does it. A Veil
 *  wallet is three wallets: the base CWallet plus a zerocoin wallet and an anon
 *  (RingCT) wallet. A bare CWallet has neither, and ScanForWalletTransactions()
 *  (zerocoin tracker) and the balance getters (anon wallet) dereference them.
 *  HD seed first, since the zerocoin and anon master keys derive from it; the anon
 *  wallet on its own mock database; broadcasting on (the -walletbroadcast default).
 *  As in CreateWalletFromFile, the CzWallet and AnonWallet are not freed: CWallet
 *  doesn't own them. Throws std::runtime_error if the anon wallet can't be set up. */
std::shared_ptr<CWallet> MakeVeilTestWallet(const std::string& name = "dummy",
                                            std::unique_ptr<WalletDatabase> database = WalletDatabase::CreateDummy(),
                                            bool fLoad = false);

#endif // BITCOIN_WALLET_TEST_WALLET_TEST_FIXTURE_H
