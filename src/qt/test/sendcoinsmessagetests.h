// Copyright (c) 2026 The Veil developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef VEIL_QT_TEST_SENDCOINSMESSAGETESTS_H
#define VEIL_QT_TEST_SENDCOINSMESSAGETESTS_H

#include <QObject>
#include <QTest>

class SendCoinsMessageTests : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void failureReasonsAreShown();
    void privateBalanceMessageDoesNotBlameZerocoin();
};

#endif // VEIL_QT_TEST_SENDCOINSMESSAGETESTS_H
