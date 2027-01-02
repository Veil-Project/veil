// Copyright (c) 2026 The Veil developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef VEIL_QT_TEST_SNAPSHOTTESTS_H
#define VEIL_QT_TEST_SNAPSHOTTESTS_H

#include <QObject>
#include <QTest>

//! Runs the snapshot downloader and the real curl program against a small
//! HTTP server on this machine.
class SnapshotTests : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void initTestCase();
    void cleanupTestCase();

    void downloadsEveryPart();
    void followsRedirects();
    void resumesPartial();
    void startsOverIfServerCannotResume();
    void keepsPartialWhenInterrupted();
    void rejectsDamagedPart();
    void reportsMissingManifest();
    void rejectsHostileManifest();
    void cancelStopsCurl();
    void destructionStopsCurl();
    void reportsMissingCurl();
};

#endif // VEIL_QT_TEST_SNAPSHOTTESTS_H
