// Copyright (c) 2026 The Veil developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/sendcoinsmessagetests.h>

#include <qt/sendcoinsdialog.h>
#include <qt/walletmodel.h>

// The Send screen's error message for each send result.
void SendCoinsMessageTests::failureReasonsAreShown()
{
    const QString reason = QStringLiteral("A zerocoin spend can only pay one address.");

    // The reason a zerocoin spend failed used to be dropped, leaving only
    // "Zerocoinspend transaction failed." (#662 and #667 refusals included).
    auto zc = SendCoinsDialog::sendCoinsReturnMessage(
        WalletModel::SendCoinsReturn(WalletModel::ZerocoinSpendFail, reason), QString(), QString());
    QVERIFY(zc.first.contains(reason));

    // RingCT that can't be spent yet says why instead of a balance message.
    const QString ringct = QStringLiteral("Your RingCT balance can't be spent yet.");
    auto rct = SendCoinsDialog::sendCoinsReturnMessage(
        WalletModel::SendCoinsReturn(WalletModel::RingCTNeedsMoreNetworkOutputs, ringct), QString(), QString());
    QCOMPARE(rct.first, ringct);
    // Shown in a box, not a toast that hides after 3.5 seconds and clips text.
    QCOMPARE(rct.second, CClientUIInterface::MSG_ERROR);
    QCOMPARE(zc.second, CClientUIInterface::MSG_ERROR);

    // OK shows nothing.
    auto ok = SendCoinsDialog::sendCoinsReturnMessage(WalletModel::SendCoinsReturn(WalletModel::OK), QString(), QString());
    QVERIFY(ok.first.isEmpty());
}

void SendCoinsMessageTests::privateBalanceMessageDoesNotBlameZerocoin()
{
    // Shown when RingCT and CT can't cover a send to a stealth address; it used
    // to say only zerocoins were accepted, which isn't so.
    auto msg = SendCoinsDialog::sendCoinsReturnMessage(
        WalletModel::SendCoinsReturn(WalletModel::AmountExceedsBalance_NoBasecoinBalanceAccepted), QString(), QString());
    QVERIFY(msg.first.contains(QStringLiteral("RingCT")));
    QVERIFY(!msg.first.contains(QStringLiteral("only zerocoins")));
}
