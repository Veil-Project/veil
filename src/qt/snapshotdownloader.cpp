// Copyright (c) 2026 The Veil developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/snapshotdownloader.h>

#include <veil/snapshot/snapshot_extract.h>

#ifdef WIN32
#include <windows.h>
#endif

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkProxy>
#include <QProcess>
#include <QStandardPaths>
#include <QStorageInfo>
#include <QStringList>

//! Hardcoded on purpose: this is the project's snapshot repo, and the
//! whole point is that the wallet only ever offers snapshots from it.
static const char* SNAPSHOT_REPO = "Veil-Project/veil-snapshots";
static const char* USER_AGENT = "VeilCore-SnapshotDownloader/1.0";

//! How many parts download at once. This is where download managers get
//! their speed: hosts commonly throttle per connection, so a few in
//! parallel fill the pipe.
static const int MAX_ACTIVE_PARTS = 6;

//! curl's exit code when it asked to resume and the server would send the
//! whole file instead.
static const int CURL_RANGE_ERROR = 33;

namespace {

QString ToHex(const unsigned char* hash)
{
    static const char* hexmap = "0123456789abcdef";
    QString out;
    out.reserve(CSHA256::OUTPUT_SIZE * 2);
    for (size_t i = 0; i < CSHA256::OUTPUT_SIZE; i++) {
        out += hexmap[hash[i] >> 4];
        out += hexmap[hash[i] & 15];
    }
    return out;
}

//! Path of the curl program, empty if there is none.
QString CurlPath()
{
#ifdef WIN32
    // Part of Windows since Windows 10 version 1803. Only that copy will do: a
    // search could pick up any curl.exe lying next to the wallet.
    wchar_t dir[MAX_PATH];
    const UINT len = GetSystemDirectoryW(dir, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return QString();
    const QString path = QString::fromWCharArray(dir, int(len)) + QStringLiteral("\\curl.exe");
    return QFile::exists(path) ? path : QString();
#else
    return QStandardPaths::findExecutable(QStringLiteral("curl"));
#endif
}

//! curl only follows the proxy environment variables. Windows and macOS keep
//! the proxy in the system settings, so look it up there and pass it on.
QStringList ProxyArgs(const QUrl& url)
{
#if defined(WIN32) || defined(Q_OS_MAC)
    for (const QNetworkProxy& proxy : QNetworkProxyFactory::systemProxyForQuery(QNetworkProxyQuery(url))) {
        QUrl address;
        if (proxy.type() == QNetworkProxy::HttpProxy) {
            address.setScheme(QStringLiteral("http"));
        } else if (proxy.type() == QNetworkProxy::Socks5Proxy) {
            address.setScheme(QStringLiteral("socks5h")); // h: the proxy resolves the name
        } else {
            break; // no proxy for this address
        }
        address.setHost(proxy.hostName());
        address.setPort(proxy.port());
        return {QStringLiteral("--proxy"), QString::fromLatin1(address.toEncoded())};
    }
#else
    Q_UNUSED(url);
#endif
    return {};
}

} // namespace

SnapshotDownloader::Active::~Active()
{
    if (file) {
        file->flush();
        delete file;
    }
}

SnapshotDownloader::SnapshotDownloader(const QString& stagingDir, const QString& chain, QObject* parent)
    : QObject(parent), m_stagingDir(stagingDir), m_chain(chain)
{
}

SnapshotDownloader::~SnapshotDownloader()
{
    for (auto it = m_active.begin(); it != m_active.end(); ++it) {
        stop(it.key());
        delete it.value();
    }
    m_active.clear();
    if (m_request) stop(m_request);
}

bool SnapshotDownloader::HaveCurl()
{
    return !CurlPath().isEmpty();
}

QProcess* SnapshotDownloader::get(const QUrl& url, qint64 resumeFrom)
{
    // -q has to come first, it keeps the user's own curl settings out of this.
    // --no-buffer passes data on as it arrives, so a cancel loses none of it.
    QStringList args{"-q", "--silent", "--show-error", "--fail", "--location", "--globoff", "--no-buffer",
                     "--connect-timeout", "30", "--user-agent", USER_AGENT};
    // a redirect must never leave HTTPS. Only the test hook in fetchManifest()
    // can start from plain HTTP.
    args << "--proto" << (url.scheme() == "https" ? "=https" : "=http,https");
    if (resumeFrom > 0) args << "--continue-at" << QString::number(resumeFrom);
    args << ProxyArgs(url) << "--url" << QString::fromLatin1(url.toEncoded());

    QProcess* curl = new QProcess(this);
    curl->setProgram(CurlPath());
    curl->setArguments(args);
    curl->setStandardInputFile(QProcess::nullDevice());
    return curl;
}

void SnapshotDownloader::start(QProcess* curl, std::function<void()> onDone)
{
    // a program that cannot be started never sends finished()
    connect(curl, &QProcess::errorOccurred, this, [onDone](QProcess::ProcessError error) {
        if (error == QProcess::FailedToStart) onDone();
    });
    connect(curl, static_cast<void (QProcess::*)(int, QProcess::ExitStatus)>(&QProcess::finished), this,
            [onDone](int, QProcess::ExitStatus) { onDone(); });
    curl->start(QIODevice::ReadOnly);
}

void SnapshotDownloader::stop(QProcess* curl)
{
    curl->disconnect(this);
    curl->kill();
    curl->waitForFinished(5000);
    curl->deleteLater();
}

QString SnapshotDownloader::curlError(QProcess* curl)
{
    if (curl->error() == QProcess::FailedToStart) return tr("curl could not be started");
    if (curl->exitStatus() == QProcess::NormalExit && curl->exitCode() == 0) return QString();
    // one line, such as "curl: (6) Could not resolve host: github.com"
    const QString text = QString::fromLocal8Bit(curl->readAllStandardError()).trimmed();
    return text.isEmpty() ? tr("curl stopped with error %1").arg(curl->exitCode()) : text;
}

void SnapshotDownloader::cancel()
{
    m_cancelled = true;
    if (!m_active.isEmpty()) {
        failAll(tr("cancelled"));
    }
}

qint64 SnapshotDownloader::StagingBytes(const QString& stagingDir)
{
    qint64 total = 0;
    QDir dir(stagingDir);
    for (const QFileInfo& fi : dir.entryInfoList(QDir::Files)) {
        total += fi.size();
    }
    return total;
}

void SnapshotDownloader::PurgeStaging(const QString& stagingDir)
{
    QDir(stagingDir).removeRecursively();
}

// ---- manifest -----------------------------------------------------------

void SnapshotDownloader::fetchManifest()
{
    // test hook: point the whole pipeline at any release base URL, used by
    // the harness to prove the flow against a tiny fixture release instead
    // of tens of gigabytes. Not a user knob, it is read once at startup
    // from the environment and never persisted.
    const QByteArray urlOverride = qgetenv("VEIL_SNAPSHOT_BASE_URL");
    if (!urlOverride.isEmpty()) {
        m_baseUrl = QString::fromUtf8(urlOverride);
        requestManifestFromBase();
        return;
    }

    if (m_chain == "main") {
        m_baseUrl = QStringLiteral("https://github.com/%1/releases/latest/download").arg(SNAPSHOT_REPO);
        requestManifestFromBase();
        return;
    }
    // testnet releases are never "latest" on GitHub, look the tag up by name
    QUrl url(QStringLiteral("https://api.github.com/repos/%1/releases?per_page=100").arg(SNAPSHOT_REPO));
    m_request = get(url);
    start(m_request, [this]() { onTagListFinished(); });
}

void SnapshotDownloader::onTagListFinished()
{
    QProcess* curl = m_request;
    m_request = nullptr;
    curl->deleteLater();
    const QString error = curlError(curl);
    if (!error.isEmpty()) {
        Q_EMIT failed(tr("could not reach GitHub to look up the snapshot: %1").arg(error));
        return;
    }
    QJsonDocument doc = QJsonDocument::fromJson(curl->readAllStandardOutput());
    QString tag;
    for (const QJsonValue& v : doc.array()) {
        QString t = v.toObject().value("tag_name").toString();
        if (t.startsWith("testnet-")) {
            tag = t;
            break;
        }
    }
    if (tag.isEmpty()) {
        Q_EMIT failed(tr("no testnet snapshot has been published yet"));
        return;
    }
    m_baseUrl = QStringLiteral("https://github.com/%1/releases/download/%2").arg(SNAPSHOT_REPO, tag);
    requestManifestFromBase();
}

void SnapshotDownloader::requestManifestFromBase()
{
    m_request = get(QUrl(m_baseUrl + "/manifest.json"));
    start(m_request, [this]() { onManifestFinished(); });
}

void SnapshotDownloader::onManifestFinished()
{
    QProcess* curl = m_request;
    m_request = nullptr;
    curl->deleteLater();
    const QString error = curlError(curl);
    if (!error.isEmpty()) {
        Q_EMIT failed(tr("could not fetch the snapshot manifest: %1").arg(error));
        return;
    }
    QJsonObject manifest = QJsonDocument::fromJson(curl->readAllStandardOutput()).object();

    m_height = manifest.value("height").toInt();
    m_totalBytes = qint64(manifest.value("compressed_bytes").toDouble());
    // added to manifests later, so older releases simply do not have it
    m_uncompressedBytes = qint64(manifest.value("uncompressed_bytes").toDouble());
    m_parts.clear();
    for (const QJsonValue& v : manifest.value("parts").toArray()) {
        QJsonObject o = v.toObject();
        Part p;
        p.file = o.value("file").toString();
        p.bytes = qint64(o.value("bytes").toDouble());
        p.sha256 = o.value("sha256").toString().toLower();
        // a manifest entry with anything missing means a broken or hostile
        // manifest, and nothing downloaded from it could ever verify
        if (p.file.isEmpty() || p.file.contains('/') || p.bytes <= 0 || p.sha256.size() != 64) {
            Q_EMIT failed(tr("the snapshot manifest is malformed"));
            return;
        }
        m_parts.push_back(p);
    }
    if (m_parts.isEmpty() || m_totalBytes <= 0) {
        Q_EMIT failed(tr("the snapshot manifest is malformed"));
        return;
    }

    QDir().mkpath(m_stagingDir);
    QStorageInfo storage(m_stagingDir);
    Q_EMIT manifestReady(m_height, m_totalBytes,
                         NeededBytes(m_totalBytes, StagingBytes(m_stagingDir)),
                         storage.bytesAvailable());
}

// ---- parts --------------------------------------------------------------

void SnapshotDownloader::startDownload()
{
    if (m_parts.isEmpty()) {
        Q_EMIT failed(tr("no manifest loaded"));
        return;
    }
    if (!m_active.isEmpty()) {
        // a second start while downloads run would reset the counters under
        // live replies and double count everything they finish
        return;
    }
    QStorageInfo storage(m_stagingDir);
    const qint64 needed = NeededBytes(m_totalBytes, StagingBytes(m_stagingDir));
    if (storage.bytesAvailable() < needed) {
        Q_EMIT failed(tr("not enough free disk space: this needs about %1 GB free")
                          .arg(needed / 1000000000));
        return;
    }
    m_doneBytes = 0;
    m_nextPart = 0;
    m_partsDone = 0;
    m_failing = false;
    m_progressTick.start();
    fillPool();
}

void SnapshotDownloader::fillPool()
{
    while (!m_cancelled && !m_failing
           && m_active.size() < MAX_ACTIVE_PARTS && m_nextPart < m_parts.size()) {
        startPart(m_nextPart++);
        if (m_failing) return; // startPart can fail the whole run
    }
    if (m_active.isEmpty() && !m_failing && m_partsDone >= m_parts.size()) {
        emitProgress(true);
        Q_EMIT downloadFinished();
    }
}

void SnapshotDownloader::startPart(int index)
{
    const Part& part = m_parts[index];
    const QString path = m_stagingDir + "/" + part.file;
    qint64 have = QFile::exists(path) ? QFileInfo(path).size() : 0;

    if (have == part.bytes) {
        // possibly complete from an earlier run, trust it only if it hashes
        if (hashFileHex(path) == part.sha256) {
            m_doneBytes += part.bytes;
            m_partsDone++;
            emitProgress(true);
            return;
        }
        QFile::remove(path);
        have = 0;
    } else if (have > part.bytes) {
        // bigger than the manifest says it should be, only garbage does that
        QFile::remove(path);
        have = 0;
    }

    std::unique_ptr<Active> ctx(new Active());
    ctx->index = index;
    ctx->hasher.reset(new CSHA256());
    if (have > 0) {
        if (!hashExistingPrefix(path, have, *ctx->hasher)) {
            // unreadable partial, start the part over
            QFile::remove(path);
            have = 0;
            ctx->hasher.reset(new CSHA256());
        }
    }

    ctx->file = new QFile(path);
    if (!ctx->file->open(have > 0 ? QIODevice::Append : QIODevice::WriteOnly)) {
        failAll(tr("cannot write to %1").arg(path));
        return;
    }
    m_doneBytes += have;
    ctx->resumedFrom = have;

    QProcess* curl = get(QUrl(m_baseUrl + "/" + part.file), have);
    m_active[curl] = ctx.release();
    connect(curl, &QProcess::readyReadStandardOutput, this, [this, curl]() { onPartReadyRead(curl); });
    start(curl, [this, curl]() { onPartFinished(curl); });
}

void SnapshotDownloader::onPartReadyRead(QProcess* curl)
{
    Active* ctx = m_active.value(curl);
    if (!ctx || m_failing) return;

    const QByteArray data = curl->readAllStandardOutput();
    if (data.isEmpty()) return;
    ctx->hasher->Write(reinterpret_cast<const unsigned char*>(data.constData()), size_t(data.size()));
    if (ctx->file->write(data) != data.size()) {
        failAll(tr("disk write failed on %1").arg(ctx->file->fileName()));
        return;
    }
    m_doneBytes += data.size();
    emitProgress(false);
}

void SnapshotDownloader::onPartFinished(QProcess* curl)
{
    onPartReadyRead(curl); // whatever is still buffered
    Active* ctx = m_active.take(curl);
    curl->deleteLater();
    if (!ctx) return;
    std::unique_ptr<Active> cleanup(ctx);

    if (m_failing) return; // an abort during shutdown of the pool

    ctx->file->flush();
    ctx->file->close();

    const QString error = curlError(curl);
    if (!error.isEmpty()) {
        if (ctx->resumedFrom > 0 && curl->exitCode() == CURL_RANGE_ERROR && !m_cancelled) {
            // the server cannot resume, so the partial is no use, start over
            m_doneBytes -= ctx->resumedFrom;
            ctx->file->remove();
            startPart(ctx->index);
            return;
        }
        // partial stays on disk for resume, a rerun picks it up
        failAll(m_cancelled ? tr("cancelled")
                            : tr("download interrupted on %1: %2, run this again to resume")
                                  .arg(m_parts[ctx->index].file, error));
        return;
    }

    const Part& part = m_parts[ctx->index];
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    ctx->hasher->Finalize(digest);
    if (ToHex(digest) != part.sha256) {
        // damaged in transit beyond resuming, only a fresh copy can fix it
        QFile::remove(m_stagingDir + "/" + part.file);
        failAll(tr("%1 failed checksum verification, deleted it, run this again").arg(part.file));
        return;
    }

    m_partsDone++;
    emitProgress(true);
    fillPool();
}

void SnapshotDownloader::failAll(const QString& reason)
{
    if (m_failing) return;
    m_failing = true;
    for (auto it = m_active.begin(); it != m_active.end(); ++it) {
        stop(it.key());
        delete it.value();
    }
    m_active.clear();
    Q_EMIT failed(reason);
}

void SnapshotDownloader::emitProgress(bool force)
{
    if (!force && m_progressTick.isValid() && m_progressTick.elapsed() < 100) return;
    m_progressTick.restart();
    Q_EMIT progress(m_doneBytes, m_totalBytes, m_partsDone, m_parts.size());
}

// ---- helpers ------------------------------------------------------------

bool SnapshotDownloader::hashExistingPrefix(const QString& path, qint64 bytes, CSHA256& hasher)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) return false;
    qint64 left = bytes;
    QByteArray buf;
    while (left > 0) {
        buf = f.read(qMin<qint64>(left, 1 << 20));
        if (buf.isEmpty()) return false;
        hasher.Write(reinterpret_cast<const unsigned char*>(buf.constData()), size_t(buf.size()));
        left -= buf.size();
    }
    return true;
}

QString SnapshotDownloader::hashFileHex(const QString& path)
{
    CSHA256 hasher;
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) return QString();
    while (!f.atEnd()) {
        QByteArray buf = f.read(1 << 20);
        hasher.Write(reinterpret_cast<const unsigned char*>(buf.constData()), size_t(buf.size()));
    }
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    hasher.Finalize(digest);
    return ToHex(digest);
}

// ---- extraction ---------------------------------------------------------

void SnapshotDownloader::extract(const QString& destDir)
{
    // the chain data about to replace the user's is only as good as what is
    // on disk right now, so re-verify every part here, independently of any
    // bookkeeping the download phase did. ~30 seconds for a mainnet
    // snapshot, and it makes counter bugs cosmetic instead of dangerous.
    for (const Part& p : m_parts) {
        const QString path = m_stagingDir + "/" + p.file;
        if (hashFileHex(path) != p.sha256) {
            QFile::remove(path);
            Q_EMIT failed(tr("%1 is damaged on disk, deleted it, run this again to refetch it").arg(p.file));
            return;
        }
    }

    std::vector<fs::path> parts;
    for (const Part& p : m_parts) {
        parts.push_back(fs::path((m_stagingDir + "/" + p.file).toStdString()));
    }
    std::string error;
    bool ok = snapshot::ExtractTarZst(
        parts, fs::path(destDir.toStdString()),
        {"blocks", "chainstate", "indexes", "zerocoin"}, error,
        [this](uint64_t bytesOut) {
            Q_EMIT extractProgress(qint64(bytesOut), m_uncompressedBytes);
            return !m_cancelled.load();
        });
    if (!ok) {
        Q_EMIT failed(tr("extraction failed: %1").arg(QString::fromStdString(error)));
        return;
    }
    Q_EMIT extractFinished();
}
