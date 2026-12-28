// Copyright (c) 2026 The Veil developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/walletpermissions.h>

#include <qt/walletmodel.h>
#include <support/allocators/secure.h>

#include <QInputDialog>
#include <QLineEdit>
#include <QMessageBox>
#include <QSettings>

namespace WalletPermissions {

static QString SettingKey(Action action)
{
    switch (action) {
    case Action::Send: return "bPassphraseForSend";
    case Action::SignMessage: return "bPassphraseForSignMessage";
    case Action::BackupWallet: return "bPassphraseForBackupWallet";
    case Action::DebugWindow: return "bPassphraseForDebugWindow";
    }
    return QString();
}

bool IsRequired(Action action)
{
    return QSettings().value(SettingKey(action), false).toBool();
}

void SetRequired(Action action, bool fRequired)
{
    QSettings().setValue(SettingKey(action), fRequired);
}

QString Describe(Action action)
{
    switch (action) {
    case Action::Send: return QObject::tr("send coins");
    case Action::SignMessage: return QObject::tr("sign a message");
    case Action::BackupWallet: return QObject::tr("back up the wallet");
    case Action::DebugWindow: return QObject::tr("open the debug window");
    }
    return QString();
}

bool AskPassphrase(WalletModel* model, QWidget* parent, const QString& strWhat)
{
    if (!model || model->getEncryptionStatus() == WalletModel::Unencrypted)
        return true;
    bool fOk = false;
    QString strPassphrase = QInputDialog::getText(parent, QObject::tr("Wallet passphrase"),
        QObject::tr("Enter the wallet passphrase to %1.").arg(strWhat), QLineEdit::Password, QString(), &fOk);
    if (!fOk)
        return false;
    SecureString passphrase;
    passphrase.reserve(256);
    passphrase.assign(strPassphrase.toStdString().c_str());
    strPassphrase.fill(QChar(' '));
    if (model->checkPassphrase(passphrase))
        return true;
    QMessageBox::warning(parent, QObject::tr("Wallet passphrase"), QObject::tr("The passphrase you entered is not correct."));
    return false;
}

bool Authorize(Action action, WalletModel* model, QWidget* parent)
{
    if (!IsRequired(action) || !model)
        return true;
    const WalletModel::EncryptionStatus status = model->getEncryptionStatus();
    if (status == WalletModel::Unencrypted)
        return true;
    // Sending and signing ask to unlock a wallet that isn't fully unlocked, which needs the passphrase anyway.
    if ((action == Action::Send || action == Action::SignMessage) && status != WalletModel::Unlocked)
        return true;
    return AskPassphrase(model, parent, Describe(action));
}

} // namespace WalletPermissions
