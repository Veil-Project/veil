// Copyright (c) 2026 The Veil developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_WINTASKBARPROGRESS_H
#define BITCOIN_QT_WINTASKBARPROGRESS_H

class QWidget;
struct ITaskbarList3;

/**
 * Shows sync progress on the window's taskbar button on Windows 7 and later (#643):
 * the button fills like a progress bar while the wallet catches up. Does nothing on
 * other platforms, or if the taskbar isn't available.
 */
class WinTaskbarProgress
{
public:
    explicit WinTaskbarProgress(QWidget* window);
    ~WinTaskbarProgress();

    WinTaskbarProgress(const WinTaskbarProgress&) = delete;
    WinTaskbarProgress& operator=(const WinTaskbarProgress&) = delete;

    /** Show progress, from 0 to 1. */
    void setProgress(double fraction);
    /** Remove the progress from the taskbar button. */
    void clear();

private:
    bool ensureTaskbar();

    QWidget* m_window;
    ITaskbarList3* m_taskbar = nullptr;
    bool m_shown = false;
};

#endif // BITCOIN_QT_WINTASKBARPROGRESS_H
