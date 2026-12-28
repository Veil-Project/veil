// Copyright (c) 2026 The Veil developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_WALLETPERMISSIONS_H
#define BITCOIN_QT_WALLETPERMISSIONS_H

#include <QString>

class QWidget;
class WalletModel;

/**
 * Wallet permissions (#639): actions the user can choose to protect with the wallet
 * passphrase, so that someone else at the computer can't do them while the wallet is
 * unlocked (for instance for staking). Each is off by default. They only apply to an
 * encrypted wallet. Turning one off needs the passphrase too; turning one on doesn't.
 */
namespace WalletPermissions {

enum class Action {
    Send,          //!< sending coins
    SignMessage,   //!< signing a message with an address's key
    BackupWallet,  //!< saving a copy of the wallet file
    DebugWindow,   //!< opening the debug window, whose console can run any wallet command
};

static const Action ALL_ACTIONS[] = {Action::Send, Action::SignMessage, Action::BackupWallet, Action::DebugWindow};

/** Whether the user chose to protect this action. */
bool IsRequired(Action action);
void SetRequired(Action action, bool fRequired);

/** What the action is, to finish "Enter the wallet passphrase to ...". */
QString Describe(Action action);

/**
 * Called before the action: true if it may go ahead. If the action is protected and the
 * wallet is encrypted, asks for the passphrase, unless the wallet is locked and the action
 * unlocks it anyway (sending and signing do). Wrong or cancelled: false.
 */
bool Authorize(Action action, WalletModel* model, QWidget* parent);

/** Ask for the passphrase and check it. True if it's right, or the wallet isn't encrypted. */
bool AskPassphrase(WalletModel* model, QWidget* parent, const QString& strWhat);

} // namespace WalletPermissions

#endif // BITCOIN_QT_WALLETPERMISSIONS_H
