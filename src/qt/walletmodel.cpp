// Copyright (c) 2011-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/walletmodel.h>

#include <qt/addresstablemodel.h>
#include <qt/guiconstants.h>
#include <qt/bitcoinunits.h>
#include <qt/optionsmodel.h>
#include <qt/paymentserver.h>
#include <qt/recentrequeststablemodel.h>
#include <qt/sendcoinsdialog.h>
#include <qt/transactiontablemodel.h>

#include <interfaces/handler.h>
#include <interfaces/node.h>
#include <key_io.h>
#include <ui_interface.h>
#include <util/system.h> // for GetBoolArg
#include <wallet/coincontrol.h>
#include <wallet/wallet.h>

#include <stdint.h>

#include <QDebug>
#include <QMessageBox>
#include <QSet>
#include <QTimer>


WalletModel::WalletModel(std::unique_ptr<interfaces::Wallet> wallet, interfaces::Node& node, const PlatformStyle *platformStyle, OptionsModel *_optionsModel, QObject *parent) :
    QObject(parent), m_wallet(std::move(wallet)), m_node(node), optionsModel(_optionsModel), addressTableModel(0),
    transactionTableModel(0),
    recentRequestsTableModel(0),
    cachedEncryptionStatus(Unencrypted),
    cachedNumBlocks(0)
{
    fHaveWatchOnly = m_wallet->haveWatchOnly();
    fForceCheckBalanceChanged = false;

    addressTableModel = new AddressTableModel(this);
    transactionTableModel = new TransactionTableModel(platformStyle, this);
    recentRequestsTableModel = new RecentRequestsTableModel(this);

    // This timer will be fired repeatedly to update the balance
    pollTimer = new QTimer(this);
    connect(pollTimer, SIGNAL(timeout()), this, SLOT(pollBalanceChanged()));
    connect(pollTimer, SIGNAL(timeout()), this, SLOT(pollMiningActivity()));
    pollTimer->start(MODEL_UPDATE_DELAY);

    subscribeToCoreSignals();
}

WalletModel::~WalletModel()
{
    unsubscribeFromCoreSignals();
}

void WalletModel::updateStatus()
{
    EncryptionStatus newEncryptionStatus = getEncryptionStatus();

    if(cachedEncryptionStatus != newEncryptionStatus) {
        Q_EMIT encryptionStatusChanged();
    }
}

void WalletModel::pollBalanceChanged()
{
    // Try to get balances and return early if locks can't be acquired. This
    // avoids the GUI from getting stuck on periodical polls if the core is
    // holding the locks for a longer time - for example, during a wallet
    // rescan.
    interfaces::WalletBalances new_balances;
    int numBlocks = -1;
    if (!m_wallet->tryGetBalances(new_balances, numBlocks)) {
        return;
    }

    if(fForceCheckBalanceChanged || m_node.getNumBlocks() != cachedNumBlocks)
    {
        fForceCheckBalanceChanged = false;

        // Balance and number of transactions might have changed
        cachedNumBlocks = m_node.getNumBlocks();

        checkBalanceChanged(new_balances);
        if(transactionTableModel)
            transactionTableModel->updateConfirmations();
    }
}

void WalletModel::pollMiningActivity()
{
    Q_EMIT updateMiningFields();
}

void WalletModel::checkBalanceChanged(const interfaces::WalletBalances& new_balances)
{
    if(new_balances.balanceChanged(m_cached_balances)) {
        m_cached_balances = new_balances;
        Q_EMIT balanceChanged(new_balances);
    }
}

void WalletModel::updateTransaction()
{
    // Balance and number of transactions might have changed
    fForceCheckBalanceChanged = true;
}

void WalletModel::updateAddressBook(const QString &address, const QString &label,
        bool isMine, const QString &purpose, int status)
{
    if(addressTableModel)
        addressTableModel->updateEntry(address, label, isMine, purpose, status);
}

void WalletModel::updateWatchOnlyFlag(bool fHaveWatchonly)
{
    fHaveWatchOnly = fHaveWatchonly;
    Q_EMIT notifyWatchonlyChanged(fHaveWatchonly);
}

bool WalletModel::validateAddress(const QString &address)
{
    std::string strAddress = address.toStdString();
    CBitcoinAddress veilAddress(strAddress);
    return IsValidDestinationString(strAddress);
}

bool WalletModel::isStealthAddress(const QString &address){
    std::string strAddress = address.toStdString();
    // Do not permit sending to basecoin addresses from the GUI
    CBitcoinAddress veilAddress(strAddress);
    return veilAddress.IsValidStealthAddress() && IsValidDestinationString(strAddress);
}

WalletModel::SendCoinsReturn WalletModel::prepareTransaction(WalletModelTransaction &transaction,
        const CCoinControl& coinControl, WalletModelSpendType &spendType, CZerocoinSpendReceipt &receipt,
        std::vector<CommitData> &vCommitData, OutputTypes inputType, bool fMintChange)
{
    CAmount total = 0;
    bool fSubtractFeeFromAmount = false;
    QList<SendCoinsRecipient> recipients = transaction.getRecipients();
    std::vector<CTempRecipient> vecSend;

    if(recipients.empty())
    {
        return OK;
    }

    QSet<QString> setAddress; // Used to detect duplicates
    int nAddresses = 0;

    // Pre-check input data for validity
    for (const SendCoinsRecipient &rcp : recipients)
    {
        if (rcp.fSubtractFeeFromAmount)
            fSubtractFeeFromAmount = true;

        if (rcp.paymentRequest.IsInitialized())
        {   // PaymentRequest...
            CAmount subtotal = 0;
            const payments::PaymentDetails& details = rcp.paymentRequest.getDetails();
            for (int i = 0; i < details.outputs_size(); i++)
            {
                const payments::Output& out = details.outputs(i);
                if (out.amount() <= 0) continue;
                subtotal += out.amount();
                const unsigned char* scriptStr = (const unsigned char*)out.script().data();
                CScript scriptPubKey(scriptStr, scriptStr+out.script().size());
                CAmount nAmount = out.amount();
                CTempRecipient recipient(nAmount, rcp.fSubtractFeeFromAmount, scriptPubKey);
                recipient.address = CBitcoinAddress(rcp.address.toStdString()).Get();
                vecSend.push_back(recipient);
            }
            if (subtotal <= 0)
            {
                return InvalidAmount;
            }
            total += subtotal;
        }
        else
        {   // User-entered veil address / amount:
            if(!validateAddress(rcp.address))
            {
                return InvalidAddress;
            }
            if(rcp.amount <= 0)
            {
                return InvalidAmount;
            }
            setAddress.insert(rcp.address);
            ++nAddresses;

            CScript scriptPubKey = GetScriptForDestination(DecodeDestination(rcp.address.toStdString()));
            CTempRecipient recipient(rcp.amount, rcp.fSubtractFeeFromAmount, scriptPubKey);
            recipient.address = CBitcoinAddress(rcp.address.toStdString()).Get();
            vecSend.push_back(recipient);

            total += rcp.amount;
        }
    }
    if(setAddress.size() != nAddresses)
    {
        return DuplicateAddress;
    }

    auto& newTx = transaction.getWtx();
    CAmount nBalance = 0;
    OutputTypes outputType;
    if (coinControl.HasSelected()) {
        nBalance = coinControl.GetValueSelected();
        inputType = static_cast<OutputTypes>(coinControl.nCoinType);
        if (total > nBalance) {
            return AmountExceedsBalance;
        }
    }

    if (inputType == OUTPUT_STANDARD && !coinControl.fZerocoinSelected) {
        spendType = WalletModelSpendType::BASECOINSPEND;
        outputType = OUTPUT_CT;
        nBalance = m_wallet->getAvailableBalance(coinControl);
    } else if (inputType == OUTPUT_STANDARD && coinControl.fZerocoinSelected
               && !boost::get<CNoDestination>(&coinControl.destChange)) {
        // A zerocoin spend mints its change as zerocoin and can't send it to a
        // custom change address (#662).
        return SendCoinsReturn(ZerocoinSpendFail,
            tr("A zerocoin spend can't send its change to a custom change address. Untick Custom change address, or select other coins."));
    } else if (inputType == OUTPUT_STANDARD && coinControl.fZerocoinSelected) {
        // A zerocoin spend pays a single address (PrepareZerocoinSpend's
        // addressTo); with more recipients the whole amount went to the first
        // one (#667).
        if (vecSend.size() > 1) {
            return SendCoinsReturn(ZerocoinSpendFail,
                tr("A zerocoin spend can only pay one address. Send to each address separately, or select other coins."));
        }
        spendType = WalletModelSpendType::ZCSPEND;
        // Get serialhash from coincontrol
        std::vector<uint256> vSerialHashes;
        coinControl.ListSelected(vSerialHashes);

        // Create the selectedMints vector
        std::vector<CZerocoinMint> vMintsSelected;
        for (auto serialHash : vSerialHashes) {
            CZerocoinMint mint;

            if (!m_wallet->getMint(serialHash, mint))
                continue;

            vMintsSelected.emplace_back(mint);
        }

        //Use low security level while zerocoin is in limp mode
        newTx = m_wallet->prepareZerocoinSpend(total, /*nSecurityLevel*/3, receipt, vMintsSelected,
                /*fMintChange*/true, /*fMinimizeChange*/false, vCommitData, libzerocoin::CoinDenomination::ZQ_ERROR,
                                               &vecSend[0].address);
        nBalance = m_wallet->getAvailableZerocoinBalance(coinControl);
    } else {
        auto balances = m_wallet->getBalances();
        // Zerocoin first, but only for a single recipient: a zerocoin spend pays one
        // address, so with more the whole amount went to the first one (#667).
        // Several recipients are paid from RingCT or CT below.
        // Nor when a custom change address is set: a zerocoin spend mints its
        // change as zerocoin (#662).
        if (!coinControl.HasSelected() && balances.zerocoin_balance > total && vecSend.size() == 1
            && boost::get<CNoDestination>(&coinControl.destChange)) {
            /**Spend Zerocoins first**/
            spendType = WalletModelSpendType::ZCSPEND;
            std::vector<CZerocoinMint> vMintsSelected;
            //Use low security level while zerocoin is in limp mode
            newTx = m_wallet->prepareZerocoinSpend(total, /*nSecurityLevel*/3, receipt, vMintsSelected,
                    fMintChange, /*fMinimizeChange*/false, vCommitData, libzerocoin::CoinDenomination::ZQ_ERROR,
                    &vecSend[0].address);
            nBalance = balances.zerocoin_balance;
        } else {
            /** If not enough zerocoin balance, spend ringct **/
            int nNetworkAnon = 0;
            if (!coinControl.HasSelected() || (coinControl.HasSelected() && (inputType == OUTPUT_RINGCT || inputType == OUTPUT_CT))) {
                spendType = WalletModelSpendType::RINGCTSPEND;
                outputType = OUTPUT_RINGCT;

                //If input type was not selected with coincontrol, then set to ringct by default
                if (inputType != OUTPUT_RINGCT && inputType != OUTPUT_CT)
                    inputType = OUTPUT_RINGCT;
                {
                    LOCK(cs_main);
                    nNetworkAnon = chainActive.Tip()->nAnonOutputs;
                }

                if (!nBalance)
                    nBalance = m_wallet->getAvailableRingCTBalance(coinControl);
            }

            if (!coinControl.HasSelected() && (total > nBalance || (nNetworkAnon < 50))) {
                /** If not enough ringct balance, spend CT **/
                // A RingCT spend needs other RingCT outputs on the network to
                // hide among, so below 50 it falls back to CT. When CT can't
                // cover the amount but RingCT could, say why, rather than the
                // generic balance message (which spoke of zerocoin).
                const CAmount nRingCTBalance = nBalance;
                spendType = WalletModelSpendType::CTSPEND;
                nBalance = m_wallet->getAvailableCTBalance(coinControl);
                inputType = OUTPUT_CT;
                if (nNetworkAnon < 50 && total > nBalance && total <= nRingCTBalance) {
                    return SendCoinsReturn(RingCTNeedsMoreNetworkOutputs,
                        tr("Your RingCT balance can't be spent yet: the network has %1 RingCT outputs and a RingCT spend needs at least 50 to hide among. Your CT balance (%2) doesn't cover this amount.")
                            .arg(nNetworkAnon)
                            .arg(BitcoinUnits::formatWithUnit(getOptionsModel()->getDisplayUnit(), nBalance)));
                }
            }
        }
    }

    for (auto &recipient : vecSend) {
        recipient.nType = outputType;
    }

    if(total > nBalance)
    {
        if(inputType == OUTPUT_STANDARD){
            return AmountExceedsBalance;
        }else{
            return AmountExceedsBalance_NoBasecoinBalanceAccepted;
        }
    }

    {
        CAmount nFeeRequired = 0;
        int nChangePosRet = -1;
        std::string strFailReason;

        if (spendType != ZCSPEND) {
            newTx = m_wallet->createTransaction(vecSend, coinControl, true /* sign */, nChangePosRet, nFeeRequired,
                                                inputType, strFailReason);
            transaction.setTransactionFee(nFeeRequired);
            if (fSubtractFeeFromAmount && newTx)
                transaction.reassignAmounts(nChangePosRet);
        }

        if(!newTx)
        {
            if(!fSubtractFeeFromAmount && (total + nFeeRequired) > nBalance)
            {
                return SendCoinsReturn(AmountWithFeeExceedsBalance);
            }
            Q_EMIT message(tr("Send Coins"), QString::fromStdString(strFailReason),
                         CClientUIInterface::MSG_ERROR);
            return TransactionCreationFailed;
        }

        // reject absurdly high fee. (This can never happen because the
        // wallet caps the fee at maxTxFee. This merely serves as a
        // belt-and-suspenders check)
        if (nFeeRequired > m_node.getMaxTxFee())
            return AbsurdFee;
    }

    return SendCoinsReturn(OK);
}

WalletModel::SendCoinsReturn WalletModel::sendCoins(WalletModelTransaction &transaction, bool fSkipCommitTx)
{
    QByteArray transaction_array; /* store serialized transaction */

    {
        std::vector<std::pair<std::string, std::string>> vOrderForm;
        for (const SendCoinsRecipient &rcp : transaction.getRecipients())
        {
            if (rcp.paymentRequest.IsInitialized())
            {
                // Make sure any payment requests involved are still valid.
                if (PaymentServer::verifyExpired(rcp.paymentRequest.getDetails())) {
                    return PaymentRequestExpired;
                }

                // Store PaymentRequests in wtx.vOrderForm in wallet.
                std::string value;
                rcp.paymentRequest.SerializeToString(&value);
                vOrderForm.emplace_back("PaymentRequest", std::move(value));
            }
            else if (!rcp.message.isEmpty()) // Message from normal veil:URI (veil:123...?message=example)
                vOrderForm.emplace_back("Message", rcp.message.toStdString());
        }

        auto& newTx = transaction.getWtx();
        std::string rejectReason;
        if (!fSkipCommitTx && !newTx->commit({} /* mapValue */, std::move(vOrderForm), rejectReason))
            return SendCoinsReturn(TransactionCommitFailed, QString::fromStdString(rejectReason));

        CDataStream ssTx(SER_NETWORK, PROTOCOL_VERSION);
        ssTx << newTx->get();
        transaction_array.append(&(ssTx[0]), ssTx.size());
    }

    // Add addresses / update labels that we've sent to the address book,
    // and emit coinsSent signal for each recipient
    for (const SendCoinsRecipient &rcp : transaction.getRecipients())
    {
        // Don't touch the address book when we have a payment request
        if (!rcp.paymentRequest.IsInitialized())
        {
            std::string strAddress = rcp.address.toStdString();
            CTxDestination dest = DecodeDestination(strAddress);
            std::string strLabel = rcp.label.toStdString();
            {
                // Check if we have a new address or an updated label
                std::string name;
                if (!m_wallet->getAddress(
                     dest, &name, /* is_mine= */ nullptr, /* purpose= */ nullptr))
                {
                    m_wallet->setAddressBook(dest, strLabel, "send");
                }
                else if (name != strLabel)
                {
                    m_wallet->setAddressBook(dest, strLabel, ""); // "" means don't change purpose
                }
            }
        }
        Q_EMIT coinsSent(this, rcp, transaction_array);
    }

    checkBalanceChanged(m_wallet->getBalances()); // update balance immediately, otherwise there could be a short noticeable delay until pollBalanceChanged hits

    return SendCoinsReturn(OK);
}

WalletModel::SendCoinsReturn WalletModel::sendZerocoins(CZerocoinSpendReceipt& receipt,
        std::vector<CommitData>& vCommitData, int computeTime)
{
    if (!m_wallet->commitZerocoinSpend(receipt, vCommitData, computeTime)) {
        return SendCoinsReturn(ZerocoinSpendFail, QString::fromStdString(receipt.GetStatusMessage()));
    }

    return SendCoinsReturn(OK);
}

OptionsModel *WalletModel::getOptionsModel()
{
    return optionsModel;
}

AddressTableModel *WalletModel::getAddressTableModel()
{
    return addressTableModel;
}

TransactionTableModel *WalletModel::getTransactionTableModel()
{
    return transactionTableModel;
}

RecentRequestsTableModel *WalletModel::getRecentRequestsTableModel()
{
    return recentRequestsTableModel;
}

WalletModel::EncryptionStatus WalletModel::getEncryptionStatus() const
{
    if (m_wallet->isUnlockedForStakingOnly())
    {
        return UnlockedForStakingOnly;
    }
    else if(!m_wallet->isCrypted())
    {
        return Unencrypted;
    }
    else if(m_wallet->isLocked())
    {
        return Locked;
    }
    else
    {
        return Unlocked;
    }
}

bool WalletModel::setWalletEncrypted(bool encrypted, const SecureString &passphrase)
{
    if(encrypted)
    {
        // Encrypt
        return m_wallet->encryptWallet(passphrase);
    }
    else
    {
        // Decrypt -- TODO; not supported yet
        return false;
    }
}

bool WalletModel::setWalletLocked(bool locked,  bool fUnlockForStakingOnly, const SecureString &passPhrase)
{
    if(locked)
    {
        // Lock
        return m_wallet->lock();
    }
    else
    {
        // Unlock
        return m_wallet->unlock(passPhrase, fUnlockForStakingOnly);
    }
}

bool WalletModel::changePassphrase(const SecureString &oldPass, const SecureString &newPass)
{
    m_wallet->lock(); // Make sure wallet is locked before attempting pass change
    return m_wallet->changeWalletPassphrase(oldPass, newPass);
}

void WalletModel::setStakingEnabled(bool fEnableStaking)
{
    m_wallet->setStakingEnabled(fEnableStaking);
}

bool WalletModel::isStakingEnabled()
{
    return m_wallet->isStakingEnabled();
}

// Handlers for core signals
static void NotifyUnload(WalletModel* walletModel)
{
    qDebug() << "NotifyUnload";
    QMetaObject::invokeMethod(walletModel, "unload", Qt::QueuedConnection);
}

static void NotifyKeyStoreStatusChanged(WalletModel *walletmodel)
{
    qDebug() << "NotifyKeyStoreStatusChanged";
    QMetaObject::invokeMethod(walletmodel, "updateStatus", Qt::QueuedConnection);
}

static void NotifyAddressBookChanged(WalletModel *walletmodel,
        const CTxDestination &address, const std::string &label, bool isMine,
        const std::string &purpose, ChangeType status)
{
    bool bench32 = true;
    if(purpose == "receive_miner"){
        bench32 = false;
    }
    QString strAddress = QString::fromStdString(EncodeDestination(address,bench32));
    QString strLabel = QString::fromStdString(label);
    QString strPurpose = QString::fromStdString(purpose);

    qDebug() << "NotifyAddressBookChanged: " + strAddress + " " + strLabel + " isMine=" + QString::number(isMine) + " purpose=" + strPurpose + " status=" + QString::number(status);
    QMetaObject::invokeMethod(walletmodel, "updateAddressBook", Qt::QueuedConnection,
                              Q_ARG(QString, strAddress),
                              Q_ARG(QString, strLabel),
                              Q_ARG(bool, isMine),
                              Q_ARG(QString, strPurpose),
                              Q_ARG(int, status));
}

static void NotifyTransactionChanged(WalletModel *walletmodel, const uint256 &hash, ChangeType status)
{
    Q_UNUSED(hash);
    Q_UNUSED(status);
    QMetaObject::invokeMethod(walletmodel, "updateTransaction", Qt::QueuedConnection);
}

static void ShowProgress(WalletModel *walletmodel, const std::string &title, int nProgress)
{
    // emits signal "showProgress"
    QMetaObject::invokeMethod(walletmodel, "showProgress", Qt::QueuedConnection,
                              Q_ARG(QString, QString::fromStdString(title)),
                              Q_ARG(int, nProgress));
}

static void NotifyWatchonlyChanged(WalletModel *walletmodel, bool fHaveWatchonly)
{
    QMetaObject::invokeMethod(walletmodel, "updateWatchOnlyFlag", Qt::QueuedConnection,
                              Q_ARG(bool, fHaveWatchonly));
}

void WalletModel::subscribeToCoreSignals()
{
    // Connect signals to wallet
    m_handler_unload = m_wallet->handleUnload(std::bind(&NotifyUnload, this));
    m_handler_status_changed = m_wallet->handleStatusChanged(std::bind(&NotifyKeyStoreStatusChanged, this));
    m_handler_address_book_changed = m_wallet->handleAddressBookChanged(std::bind(NotifyAddressBookChanged, this, std::placeholders::_1, std::placeholders::_2, std::placeholders::_3, std::placeholders::_4, std::placeholders::_5));
    m_handler_transaction_changed = m_wallet->handleTransactionChanged(std::bind(NotifyTransactionChanged, this, std::placeholders::_1, std::placeholders::_2));
    m_handler_show_progress = m_wallet->handleShowProgress(std::bind(ShowProgress, this, std::placeholders::_1, std::placeholders::_2));
    m_handler_watch_only_changed = m_wallet->handleWatchOnlyChanged(std::bind(NotifyWatchonlyChanged, this, std::placeholders::_1));
}

void WalletModel::unsubscribeFromCoreSignals()
{
    // Disconnect signals from wallet
    m_handler_unload->disconnect();
    m_handler_status_changed->disconnect();
    m_handler_address_book_changed->disconnect();
    m_handler_transaction_changed->disconnect();
    m_handler_show_progress->disconnect();
    m_handler_watch_only_changed->disconnect();
}

// WalletModel::UnlockContext implementation
WalletModel::UnlockContext WalletModel::requestUnlock()
{
    auto status = getEncryptionStatus();
    if(status == Locked || status == UnlockedForStakingOnly)
    {
        // Request UI to unlock wallet
        Q_EMIT requireUnlock();
    }
    // If wallet is still locked, unlock was failed or cancelled, mark context as invalid
    auto newStatus = getEncryptionStatus();
    bool valid = newStatus != Locked && newStatus != UnlockedForStakingOnly;

    return UnlockContext(this, valid, status);
}

WalletModel::UnlockContext::UnlockContext(WalletModel *_wallet, bool _valid, EncryptionStatus _statusReturn):
        wallet(_wallet),
        valid(_valid),
        statusReturn(_statusReturn)
{
}

WalletModel::UnlockContext::~UnlockContext()
{
    if(valid)
    {
        bool fStakingOnly = statusReturn == UnlockedForStakingOnly;
        if (statusReturn == Locked || fStakingOnly)
            wallet->setWalletLocked(true, fStakingOnly);
    }
}

void WalletModel::UnlockContext::CopyFrom(const UnlockContext& rhs)
{
    // Transfer context; old object no longer relocks wallet
    *this = rhs;
    rhs.statusReturn = Unlocked;
}

void WalletModel::loadReceiveRequests(std::vector<std::string>& vReceiveRequests)
{
    vReceiveRequests = m_wallet->getDestValues("rr"); // receive request
}

bool WalletModel::saveReceiveRequest(const std::string &sAddress, const int64_t nId, const std::string &sRequest)
{
    CTxDestination dest = DecodeDestination(sAddress);

    std::stringstream ss;
    ss << nId;
    std::string key = "rr" + ss.str(); // "rr" prefix = "receive request" in destdata

    if (sRequest.empty())
        return m_wallet->eraseDestData(dest, key);
    else
        return m_wallet->addDestData(dest, key, sRequest);
}

bool WalletModel::bumpFee(uint256 hash)
{
    CCoinControl coin_control;
    coin_control.m_signal_bip125_rbf = true;
    std::vector<std::string> errors;
    CAmount old_fee;
    CAmount new_fee;
    CMutableTransaction mtx;
    if (!m_wallet->createBumpTransaction(hash, coin_control, 0 /* totalFee */, errors, old_fee, new_fee, mtx)) {
        QMessageBox::critical(0, tr("Fee bump error"), tr("Increasing transaction fee failed") + "<br />(" +
            (errors.size() ? QString::fromStdString(errors[0]) : "") +")");
         return false;
    }

    // allow a user based fee verification
    QString questionString = tr("Do you want to increase the fee?");
    questionString.append("<br />");
    questionString.append("<table style=\"text-align: left;\">");
    questionString.append("<tr><td>");
    questionString.append(tr("Current fee:"));
    questionString.append("</td><td>");
    questionString.append(BitcoinUnits::formatHtmlWithUnit(getOptionsModel()->getDisplayUnit(), old_fee));
    questionString.append("</td></tr><tr><td>");
    questionString.append(tr("Increase:"));
    questionString.append("</td><td>");
    questionString.append(BitcoinUnits::formatHtmlWithUnit(getOptionsModel()->getDisplayUnit(), new_fee - old_fee));
    questionString.append("</td></tr><tr><td>");
    questionString.append(tr("New fee:"));
    questionString.append("</td><td>");
    questionString.append(BitcoinUnits::formatHtmlWithUnit(getOptionsModel()->getDisplayUnit(), new_fee));
    questionString.append("</td></tr></table>");
    SendConfirmationDialog confirmationDialog(tr("Confirm fee bump"), questionString);
    confirmationDialog.exec();
    QMessageBox::StandardButton retval = static_cast<QMessageBox::StandardButton>(confirmationDialog.result());

    // cancel sign&broadcast if user doesn't want to bump the fee
    if (retval != QMessageBox::Yes) {
        return false;
    }

    WalletModel::UnlockContext ctx(requestUnlock());
    if(!ctx.isValid())
    {
        return false;
    }

    // sign bumped transaction
    if (!m_wallet->signBumpTransaction(mtx)) {
        QMessageBox::critical(0, tr("Fee bump error"), tr("Can't sign transaction."));
        return false;
    }
    // commit the bumped transaction
    uint256 txid;
    if(!m_wallet->commitBumpTransaction(hash, std::move(mtx), errors, txid)) {
        QMessageBox::critical(0, tr("Fee bump error"), tr("Could not commit transaction") + "<br />(" +
            QString::fromStdString(errors[0])+")");
         return false;
    }
    return true;
}

bool WalletModel::isWalletEnabled()
{
   return !gArgs.GetBoolArg("-disablewallet", DEFAULT_DISABLE_WALLET);
}

bool WalletModel::privateKeysDisabled() const
{
    return m_wallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS);
}

QString WalletModel::getWalletName() const
{
    return QString::fromStdString(m_wallet->getWalletName());
}

bool WalletModel::isMultiwallet()
{
    return m_node.getWallets().size() > 1;
}
