// Copyright (c) 2026 The Veil developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef VEIL_QT_TEST_STYLESHEETTESTS_H
#define VEIL_QT_TEST_STYLESHEETTESTS_H

#include <QObject>
#include <QTest>

class StyleSheetTests : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void stylesheetsParse();
    void lightThemeReadableWithDarkSystemPalette();
};

#endif // VEIL_QT_TEST_STYLESHEETTESTS_H
