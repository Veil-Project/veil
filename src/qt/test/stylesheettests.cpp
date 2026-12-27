// Copyright (c) 2026 The Veil developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/stylesheettests.h>

#include <qt/platformstyle.h>
#include <qt/sendcoinsdialog.h>

#include <QApplication>
#include <QFile>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPalette>
#include <QStringList>

#include <memory>

static void InitVeilResources()
{
    // The style sheets are compiled into libbitcoinqt's resources, which a static
    // link leaves out unless something asks for them.
    Q_INIT_RESOURCE(veil);
}

namespace {
QString ReadSheet(const QString& path)
{
    InitVeilResources();
    QFile f(path);
    if (!f.open(QFile::ReadOnly))
        return QString();
    return QLatin1String(f.readAll());
}

QStringList g_messages;
void CaptureMessages(QtMsgType, const QMessageLogContext&, const QString& msg)
{
    g_messages << msg;
}

// The palette a system in dark mode gives widgets: light text on dark.
QPalette DarkSystemPalette()
{
    QPalette p;
    p.setColor(QPalette::Window, QColor("#1e1e1e"));
    p.setColor(QPalette::WindowText, Qt::white);
    p.setColor(QPalette::Base, QColor("#2b2b2b"));
    p.setColor(QPalette::Text, Qt::white);
    p.setColor(QPalette::Button, QColor("#3a3a3a"));
    p.setColor(QPalette::ButtonText, Qt::white);
    return p;
}
} // namespace

// A merge left conflict markers in main.css once, and Qt stops applying a style sheet
// at the first thing it can't parse, silently in the app (#662's review). Both themes
// must parse completely.
void StyleSheetTests::stylesheetsParse()
{
    const QString light = ReadSheet(":/css/main");
    const QString dark = ReadSheet(":/css/main-dark");
    QVERIFY(!light.isEmpty());
    QVERIFY(!dark.isEmpty());
    for (const QString& sheet : {light, light + dark}) {
        QVERIFY(!sheet.contains("<<<<<<<"));
        QVERIFY(!sheet.contains(">>>>>>>"));
        g_messages.clear();
        QtMessageHandler prev = qInstallMessageHandler(CaptureMessages);
        QWidget w;
        w.setStyleSheet(sheet);
        w.ensurePolished();
        qInstallMessageHandler(prev);
        for (const QString& msg : g_messages)
            QVERIFY2(!msg.contains("Could not parse"), qPrintable(msg));
    }
}

// With macOS in dark mode the light theme's Send tab had white text on white fields,
// and message boxes from it were blank white boxes: they kept the system's light text
// colour on the light theme's white. Every visible text field and message box label
// must get a text colour from the style sheet, not the dark system palette's white.
// (The test platform draws no text, and a style sheet's background isn't reflected in
// the palette, so this checks the text colour itself.)
void StyleSheetTests::lightThemeReadableWithDarkSystemPalette()
{
    const QPalette prevPalette = QApplication::palette();
    QApplication::setPalette(DarkSystemPalette());
    const QString light = ReadSheet(":/css/main");
    QVERIFY(!light.isEmpty());

    std::unique_ptr<const PlatformStyle> platformStyle(PlatformStyle::instantiate("other"));
    SendCoinsDialog dialog(platformStyle.get());
    dialog.setStyleSheet(light);
    dialog.ensurePolished();

    dialog.resize(1000, 700);
    dialog.show();
    QApplication::processEvents();
    int nFields = 0;
    for (QLineEdit* edit : dialog.findChildren<QLineEdit*>()) {
        if (!edit->isVisible())
            continue; // hidden parts of the form (e.g. the old fee controls)
        const QColor text = edit->palette().color(QPalette::Text);
        QVERIFY2(text != DarkSystemPalette().color(QPalette::Text),
                 qPrintable(QString("%1: text keeps the system's %2, invisible on the light theme").arg(edit->objectName(), text.name())));
        nFields++;
    }
    QVERIFY(nFields >= 3); // the address, amount and label fields at least

    QMessageBox box(QMessageBox::Information, "title", "The transaction is now being generated.", QMessageBox::Ok, &dialog);
    box.show();
    QApplication::processEvents();
    int nLabels = 0;
    for (QLabel* label : box.findChildren<QLabel*>()) {
        if (label->text().isEmpty())
            continue;
        const QColor text = label->palette().color(label->foregroundRole());
        QVERIFY2(text != DarkSystemPalette().color(QPalette::WindowText),
                 qPrintable(QString("message box label: text keeps the system's %1, invisible on the light theme").arg(text.name())));
        nLabels++;
    }
    QVERIFY(nLabels >= 1);

    QApplication::setPalette(prevPalette);
}
