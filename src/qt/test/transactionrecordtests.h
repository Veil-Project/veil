// Copyright (c) 2026 The Veil developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef VEIL_QT_TEST_TRANSACTIONRECORDTESTS_H
#define VEIL_QT_TEST_TRANSACTIONRECORDTESTS_H

#include <QObject>
#include <QTest>

class TransactionRecordTests : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void receivedRingCtShowsOwnedAddress();
};

#endif // VEIL_QT_TEST_TRANSACTIONRECORDTESTS_H
