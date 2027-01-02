// Copyright (c) 2026 The Veil developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/wintaskbarprogress.h>

#include <QWidget>

#if defined(Q_OS_WIN)
#include <windows.h>
#include <shobjidl.h>
#endif

#include <algorithm>

/** Resolution of the taskbar progress. */
static const unsigned long long TASKBAR_PROGRESS_TOTAL = 10000;

WinTaskbarProgress::WinTaskbarProgress(QWidget* window) : m_window(window)
{
}

WinTaskbarProgress::~WinTaskbarProgress()
{
#if defined(Q_OS_WIN)
    if (m_taskbar)
        m_taskbar->Release();
#endif
}

bool WinTaskbarProgress::ensureTaskbar()
{
#if defined(Q_OS_WIN)
    if (m_taskbar)
        return true;
    // The window's taskbar button must exist first, so wait until it's shown. Qt has already
    // initialised COM on the GUI thread. If creating the interface fails, try again next time.
    if (!m_window || !m_window->isVisible())
        return false;
    ITaskbarList3* taskbar = nullptr;
    if (FAILED(CoCreateInstance(CLSID_TaskbarList, nullptr, CLSCTX_INPROC_SERVER, IID_ITaskbarList3,
                                reinterpret_cast<void**>(&taskbar))) || !taskbar)
        return false;
    if (FAILED(taskbar->HrInit())) {
        taskbar->Release();
        return false;
    }
    m_taskbar = taskbar;
    return true;
#else
    return false;
#endif
}

void WinTaskbarProgress::setProgress(double fraction)
{
#if defined(Q_OS_WIN)
    if (!ensureTaskbar())
        return;
    const HWND hwnd = reinterpret_cast<HWND>(m_window->winId());
    const double clamped = std::min(1.0, std::max(0.0, fraction));
    if (!m_shown) {
        m_taskbar->SetProgressState(hwnd, TBPF_NORMAL);
        m_shown = true;
    }
    m_taskbar->SetProgressValue(hwnd, static_cast<ULONGLONG>(clamped * TASKBAR_PROGRESS_TOTAL + 0.5), TASKBAR_PROGRESS_TOTAL);
#else
    (void)fraction;
#endif
}

void WinTaskbarProgress::clear()
{
#if defined(Q_OS_WIN)
    if (!m_shown || !m_taskbar)
        return;
    m_taskbar->SetProgressState(reinterpret_cast<HWND>(m_window->winId()), TBPF_NOPROGRESS);
    m_shown = false;
#endif
}
