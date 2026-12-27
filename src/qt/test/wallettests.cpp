#include <qt/test/wallettests.h>
#include <qt/veil/balance.h>
#include <consensus/validation.h>
#include <wallet/coincontrol.h>
#include <chainparams.h>
#include <wallet/test/wallet_test_fixture.h>
#include <qt/test/util.h>

#include <interfaces/node.h>
#include <qt/bitcoinamountfield.h>
#include <qt/callback.h>
#include <qt/optionsmodel.h>
#include <qt/platformstyle.h>
#include <qt/qvalidatedlineedit.h>
#include <qt/sendcoinsdialog.h>
#include <qt/sendcoinsentry.h>
#include <qt/transactiontablemodel.h>
#include <qt/transactionview.h>
#include <qt/walletmodel.h>
#include <key_io.h>
#include <test/test_veil.h>
#include <validation.h>
#include <wallet/wallet.h>
#include <qt/overviewpage.h>
#include <qt/receivecoinsdialog.h>
#include <qt/recentrequeststablemodel.h>
#include <qt/receiverequestdialog.h>

#include <memory>

#include <QAbstractButton>
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>
#include <QTextEdit>
#include <QListView>
#include <QDialogButtonBox>

namespace
{
//! Send coins to address and return txid.
//
// Bitcoin's test drove SendCoinsDialog here. Veil's send dialog opens its
// confirmation through the main window (WalletView/BitcoinGUI), which this test
// doesn't create, so send through the wallet instead and check the GUI's
// transaction list picks the transactions up.
uint256 SendCoins(CWallet& wallet, const CTxDestination& address, CAmount amount)
{
    CTransactionRef tx;
    CReserveKey reservekey(&wallet);
    CAmount fee;
    int changePos = -1;
    std::string error;
    CCoinControl coinControl;
    CRecipient recipient{GetScriptForDestination(address), amount, false /* subtract fee */};
    if (!wallet.CreateTransaction({recipient}, tx, reservekey, fee, changePos, error, coinControl)) {
        QWARN(("CreateTransaction failed: " + error).c_str());
        return {};
    }
    CValidationState state;
    if (!wallet.CommitTransaction(tx, {}, {}, &reservekey, nullptr, state)) {
        QWARN(("CommitTransaction failed: " + FormatStateMessage(state)).c_str());
        return {};
    }
    return tx->GetHash();
}

//! Find index of txid in transaction list.
QModelIndex FindTx(const QAbstractItemModel& model, const uint256& txid)
{
    QString hash = QString::fromStdString(txid.ToString());
    int rows = model.rowCount({});
    for (int row = 0; row < rows; ++row) {
        QModelIndex index = model.index(row, 0, {});
        if (model.data(index, TransactionTableModel::TxHashRole) == hash) {
            return index;
        }
    }
    return {};
}


//! Simple qt wallet tests.
//
// Test widgets can be debugged interactively calling show() on them and
// manually running the event loop, e.g.:
//
//     sendCoinsDialog.show();
//     QEventLoop().exec();
//
// This also requires overriding the default minimal Qt platform:
//
//     src/qt/test/test_veil-qt -platform xcb      # Linux
//     src/qt/test/test_veil-qt -platform windows  # Windows
//     src/qt/test/test_veil-qt -platform cocoa    # macOS
void TestGUI()
{
    // Set up wallet and chain with CoinbaseMaturity() + 5 blocks (5 mature blocks for
    // spending). TestChain100Setup mines CoinbaseMaturity() blocks: 10 on Veil's
    // regtest, not Bitcoin's 100.
    TestChain100Setup test;
    for (int i = 0; i < 5; ++i) {
        test.CreateAndProcessBlock({}, GetScriptForRawPubKey(test.coinbaseKey.GetPubKey()));
    }
    // A bare CWallet has no zerocoin or anon wallet, and ScanForWalletTransactions
    // below crashed on the missing zerocoin tracker. Build it like a real wallet.
    std::shared_ptr<CWallet> wallet = MakeVeilTestWallet("mock", WalletDatabase::CreateMock(), true /* fLoad */);
    {
        LOCK(wallet->cs_wallet);
        wallet->SetAddressBook(GetDestinationForKey(test.coinbaseKey.GetPubKey(), wallet->m_default_address_type), "", "receive");
        wallet->AddKeyPubKey(test.coinbaseKey, test.coinbaseKey.GetPubKey());
    }
    {
        LOCK(cs_main);
        WalletRescanReserver reserver(wallet.get());
        reserver.reserve();
        wallet->ScanForWalletTransactions(chainActive.Genesis(), nullptr, reserver, true);
    }
    wallet->SetBroadcastTransactions(true);

    // Create widgets for sending coins and listing transactions.
    std::unique_ptr<const PlatformStyle> platformStyle(PlatformStyle::instantiate("other"));
    SendCoinsDialog sendCoinsDialog(platformStyle.get());
    TransactionView transactionView(platformStyle.get());
    auto node = interfaces::MakeNode();
    OptionsModel optionsModel(*node);
    AddWallet(wallet);
    WalletModel walletModel(std::move(node->getWallets().back()), *node, platformStyle.get(), &optionsModel);
    RemoveWallet(wallet);
    sendCoinsDialog.setModel(&walletModel);
    transactionView.setModel(&walletModel);

    // Send two transactions, and verify they are added to transaction list.
    TransactionTableModel* transactionTableModel = walletModel.getTransactionTableModel();
    const int nSetupRows = Params().CoinbaseMaturity() + 5;
    QCOMPARE(transactionTableModel->rowCount({}), nSetupRows);
    uint256 txid1 = SendCoins(*wallet.get(), CKeyID(), 5 * COIN);
    uint256 txid2 = SendCoins(*wallet.get(), CKeyID(), 10 * COIN);
    QVERIFY(!txid1.IsNull());
    QVERIFY(!txid2.IsNull());
    // The transaction list learns about new transactions through queued signals;
    // Bitcoin's send dialog ran the event loop in its confirmation, the wallet
    // send above doesn't, so let them through.
    QApplication::processEvents();
    QCOMPARE(transactionTableModel->rowCount({}), nSetupRows + 2);
    QVERIFY(FindTx(*transactionTableModel, txid1).isValid());
    QVERIFY(FindTx(*transactionTableModel, txid2).isValid());

    // Bitcoin's bumpfee checks are gone: Veil doesn't signal BIP125 RBF
    // (SendCoinsDialog sets m_signal_bip125_rbf = false), so there is no
    // replaceable transaction to bump.

    // Check the current balance shown. Veil shows it in its Balance widget (Bitcoin's
    // OverviewPage has no labelBalance in Veil): the total of the basecoin, CT,
    // RingCT and zerocoin balances.
    Balance balanceWidget(nullptr, nullptr);
    balanceWidget.setWalletModel(&walletModel);
    QLabel* balanceLabel = balanceWidget.findChild<QLabel*>("labelBalance");
    QVERIFY(balanceLabel);
    QString balanceText = balanceLabel->text();
    int unit = walletModel.getOptionsModel()->getDisplayUnit();
    const interfaces::WalletBalances balances = walletModel.wallet().getBalances();
    const CAmount balance = balances.basecoin_balance + balances.ct_balance + balances.ring_ct_balance + balances.zerocoin_balance;
    QVERIFY(balance > 0);
    QString balanceComparison = BitcoinUnits::formatWithUnit(unit, balance, false, BitcoinUnits::separatorAlways);
    QCOMPARE(balanceText, balanceComparison);

    // Check Request Payment button
    ReceiveCoinsDialog receiveCoinsDialog(platformStyle.get());
    receiveCoinsDialog.setModel(&walletModel);
    RecentRequestsTableModel* requestTableModel = walletModel.getRecentRequestsTableModel();

    // Label input
    QLineEdit* labelInput = receiveCoinsDialog.findChild<QLineEdit*>("reqLabel");
    labelInput->setText("TEST_LABEL_1");

    // Amount input
    BitcoinAmountField* amountInput = receiveCoinsDialog.findChild<BitcoinAmountField*>("reqAmount");
    amountInput->setValue(1);

    // Message input
    QLineEdit* messageInput = receiveCoinsDialog.findChild<QLineEdit*>("reqMessage");
    messageInput->setText("TEST_MESSAGE_1");
    int initialRowCount = requestTableModel->rowCount({});
    QPushButton* requestPaymentButton = receiveCoinsDialog.findChild<QPushButton*>("receiveButton");
    requestPaymentButton->click();
    for (QWidget* widget : QApplication::topLevelWidgets()) {
        if (widget->inherits("ReceiveRequestDialog")) {
            ReceiveRequestDialog* receiveRequestDialog = qobject_cast<ReceiveRequestDialog*>(widget);
            QTextEdit* rlist = receiveRequestDialog->QObject::findChild<QTextEdit*>("outUri");
            QString paymentText = rlist->toPlainText();
            QStringList paymentTextList = paymentText.split('\n');
            QCOMPARE(paymentTextList.at(0), QString("Payment information"));
            QVERIFY(paymentTextList.at(1).indexOf(QString("URI: veil:")) != -1);
            QVERIFY(paymentTextList.at(2).indexOf(QString("Address:")) != -1);
            QCOMPARE(paymentTextList.at(3), QString("Amount: 0.00000001 ") + QString::fromStdString(CURRENCY_UNIT));
            QCOMPARE(paymentTextList.at(4), QString("Label: TEST_LABEL_1"));
            QCOMPARE(paymentTextList.at(5), QString("Message: TEST_MESSAGE_1"));
        }
    }

    // Clear button
    QPushButton* clearButton = receiveCoinsDialog.findChild<QPushButton*>("clearButton");
    clearButton->click();
    QCOMPARE(labelInput->text(), QString(""));
    QCOMPARE(amountInput->value(), CAmount(0));
    QCOMPARE(messageInput->text(), QString(""));

    // Check addition to history
    int currentRowCount = requestTableModel->rowCount({});
    QCOMPARE(currentRowCount, initialRowCount+1);

    // Check Remove button
    QTableView* table = receiveCoinsDialog.findChild<QTableView*>("recentRequestsView");
    table->selectRow(currentRowCount-1);
    QPushButton* removeRequestButton = receiveCoinsDialog.findChild<QPushButton*>("removeRequestButton");
    removeRequestButton->click();
    QCOMPARE(requestTableModel->rowCount({}), currentRowCount-1);
}

} // namespace

void WalletTests::walletTests()
{
    TestGUI();
}
