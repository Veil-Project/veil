// Copyright (c) 2016-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/test/wallet_test_fixture.h>

#include <rpc/server.h>
#include <veil/ringct/anonwallet.h>
#include <veil/zerocoin/zwallet.h>
#include <wallet/db.h>

#include <stdexcept>

WalletTestingSetup::WalletTestingSetup(const std::string& chainName):
    TestingSetup(chainName), m_wallet("mock", WalletDatabase::CreateMock())
{
    bool fFirstRun;
    m_wallet.LoadWallet(fFirstRun);
    RegisterValidationInterface(&m_wallet);

    RegisterWalletRPCCommands(tableRPC);
}

WalletTestingSetup::~WalletTestingSetup()
{
    UnregisterValidationInterface(&m_wallet);
}

std::shared_ptr<CWallet> MakeVeilTestWallet(const std::string& name, std::unique_ptr<WalletDatabase> database, bool fLoad)
{
    auto wallet = std::make_shared<CWallet>(name, std::move(database));
    if (fLoad) {
        bool fFirstRun;
        wallet->LoadWallet(fFirstRun);
    }
    wallet->SetHDSeed(wallet->GenerateNewSeed());
    wallet->setZWallet(new CzWallet(wallet.get()));

    std::shared_ptr<WalletDatabase> anonDatabase = WalletDatabase::CreateMock();
    {
        // Only a batch opened with 'c' creates the in-memory db file, and
        // AnonWallet's own batches open "r+".
        WalletBatch batch(*anonDatabase, "cr+");
    }
    AnonWallet* anonwallet = new AnonWallet(wallet, "anonwallet", anonDatabase);
    CExtKey extMasterAnon;
    if (!wallet->GetAnonWalletSeed(extMasterAnon) || !anonwallet->Initialise(&extMasterAnon))
        throw std::runtime_error("MakeVeilTestWallet: failed to set up the anon wallet");
    wallet->SetAnonWallet(anonwallet);
    wallet->SetBroadcastTransactions(true);
    return wallet;
}
