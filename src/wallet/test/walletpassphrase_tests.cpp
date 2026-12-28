// Copyright (c) 2026 The Veil developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// #639: CWallet::CheckWalletPassphrase tells a right passphrase from a wrong one,
// and changes nothing about the wallet's lock state.

#include <wallet/test/wallet_test_fixture.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>
#include <veil/ringct/anonwallet.h>
#include <veil/zerocoin/zwallet.h>

#include <boost/test/unit_test.hpp>

namespace {
// A Veil wallet: the base CWallet with its zerocoin and anon (RingCT) wallets, wired the way
// CWallet::CreateWalletFromFile does it. Encrypting also encrypts those.
std::shared_ptr<CWallet> MakeTestWallet(std::unique_ptr<WalletDatabase> database)
{
    auto wallet = std::make_shared<CWallet>("passphrase-test", std::move(database));
    wallet->SetHDSeed(wallet->GenerateNewSeed());
    wallet->setZWallet(new CzWallet(wallet.get()));
    std::shared_ptr<WalletDatabase> anonDatabase = WalletDatabase::CreateMock();
    {
        WalletBatch batch(*anonDatabase, "cr+");
    }
    AnonWallet* anonwallet = new AnonWallet(wallet, "anonwallet", anonDatabase);
    CExtKey extMasterAnon;
    BOOST_REQUIRE(wallet->GetAnonWalletSeed(extMasterAnon));
    BOOST_REQUIRE(anonwallet->Initialise(&extMasterAnon));
    wallet->SetAnonWallet(anonwallet);
    return wallet;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(walletpassphrase_tests, WalletTestingSetup)

BOOST_AUTO_TEST_CASE(check_passphrase_changes_nothing)
{
    // Encrypting rewrites the wallet file, so use a real one in the test's data directory
    // (a mock database would leave a wallet.dat in the current directory).
    std::unique_ptr<WalletDatabase> database = WalletDatabase::Create(GetDataDir() / "passphrase-test" / "wallet.dat");
    {
        WalletBatch batch(*database, "cr+");
    }
    std::shared_ptr<CWallet> wallet = MakeTestWallet(std::move(database));
    const SecureString passphrase("correct horse battery staple");
    const SecureString wrong("wrong passphrase");

    // Not encrypted: there's no passphrase to check.
    BOOST_CHECK(!wallet->CheckWalletPassphrase(passphrase));

    BOOST_REQUIRE(wallet->EncryptWallet(passphrase));
    BOOST_REQUIRE(wallet->IsCrypted());

    // Locked: right and wrong are told apart, and it stays locked.
    if (!wallet->IsLocked())
        wallet->Lock();
    BOOST_REQUIRE(wallet->IsLocked());
    BOOST_CHECK(wallet->CheckWalletPassphrase(passphrase));
    BOOST_CHECK(wallet->IsLocked());
    BOOST_CHECK(!wallet->CheckWalletPassphrase(wrong));
    BOOST_CHECK(wallet->IsLocked());

    // Unlocked for staking only: still staking-only after either check. (In this test wallet
    // Unlock reports failure after the keys are unlocked, when it loads the zerocoin and anon
    // wallets' state, so check the resulting state instead of its result.)
    wallet->Unlock(passphrase, /*fUnlockForStakingOnly=*/true);
    BOOST_REQUIRE(!wallet->IsLocked());
    BOOST_REQUIRE(wallet->IsUnlockedForStakingOnly());
    BOOST_CHECK(wallet->CheckWalletPassphrase(passphrase));
    BOOST_CHECK(!wallet->CheckWalletPassphrase(wrong));
    BOOST_CHECK(!wallet->IsLocked());
    BOOST_CHECK(wallet->IsUnlockedForStakingOnly());

    // Fully unlocked: stays fully unlocked.
    wallet->Unlock(passphrase, /*fUnlockForStakingOnly=*/false);
    BOOST_REQUIRE(!wallet->IsLocked());
    BOOST_REQUIRE(!wallet->IsUnlockedForStakingOnly());
    BOOST_CHECK(wallet->CheckWalletPassphrase(passphrase));
    BOOST_CHECK(!wallet->CheckWalletPassphrase(wrong));
    BOOST_CHECK(!wallet->IsLocked());
    BOOST_CHECK(!wallet->IsUnlockedForStakingOnly());
}

BOOST_AUTO_TEST_SUITE_END()
