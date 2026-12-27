// Copyright (c) 2026 The Veil developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/transactionrecordtests.h>

#include <interfaces/wallet.h>
#include <key_io.h>
#include <primitives/transaction.h>
#include <qt/transactionrecord.h>
#include <veil/ringct/outputrecord.h>
#include <uint256.h>
#include <util/strencodings.h>
#include <veil/ringct/transactionrecord.h>

#include <QList>

namespace {
// A received RingCT transaction as the receiving wallet records it (#988): its own
// output, which has the receiving address, and an output it doesn't own and has
// no address for. txout_address is indexed like rtx.vout.
interfaces::WalletTx MakeReceivedRingCt(const CTxDestination& ours, bool fOwnedFirst)
{
    CMutableTransaction mtx;
    mtx.vin.resize(1);
    mtx.vpout.push_back(MAKE_OUTPUT<CTxOutRingCT>());
    mtx.vpout.push_back(MAKE_OUTPUT<CTxOutRingCT>());

    interfaces::WalletTx wtx;
    wtx.tx = MakeTransactionRef(mtx);
    wtx.has_rtx = true;

    COutputRecord owned;
    owned.n = fOwnedFirst ? 0 : 1;
    owned.nType = OUTPUT_RINGCT;
    owned.nFlags = ORF_OWNED;
    owned.SetValue(50000 * COIN);

    COutputRecord other;
    other.n = fOwnedFirst ? 1 : 0;
    other.nType = OUTPUT_RINGCT;
    other.nFlags = 0;
    other.SetValue(1);

    wtx.rtx.InsertOutput(owned);
    wtx.rtx.InsertOutput(other);
    for (const COutputRecord& r : wtx.rtx.vout)
        wtx.txout_address.push_back(r.nFlags & ORF_OWNED ? ours : CTxDestination(CNoDestination()));
    return wtx;
}
} // namespace

void TransactionRecordTests::receivedRingCtShowsOwnedAddress()
{
    const CTxDestination ours = CKeyID(uint160(ParseHex("0102030405060708090a0b0c0d0e0f1011121314")));
    const QString expected = QString::fromStdString(CBitcoinAddress(ours).ToString());

    for (bool fOwnedFirst : {true, false}) {
        QList<TransactionRecord> parts = TransactionRecord::decomposeTransaction(MakeReceivedRingCt(ours, fOwnedFirst));
        QCOMPARE(parts.size(), 1);
        // Whatever order the outputs come in, the record shows the receiving
        // address (and so its label), never "anonymous".
        QCOMPARE(QString::fromStdString(parts[0].address), expected);
    }
}
