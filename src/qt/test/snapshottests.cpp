// Copyright (c) 2026 The Veil developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/snapshottests.h>

#include <qt/snapshotdownloader.h>

#include <QCryptographicHash>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMap>
#include <QPointer>
#include <QSignalSpy>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTemporaryDir>
#include <QThread>

namespace {

const int TIMEOUT_MS = 20000;

//! Different content for every part, larger than the pipe curl writes to.
QByteArray PartData(int index, int size = 300000)
{
    QByteArray data;
    data.reserve(size);
    quint32 x = 12345 + index;
    while (data.size() < size) {
        x = x * 1103515245 + 12345;
        data.append(char(x >> 16));
    }
    return data;
}

//! A release with a manifest and some parts, served over HTTP.
class ReleaseServer
{
public:
    explicit ReleaseServer(int partCount)
    {
        for (int i = 0; i < partCount; i++) {
            files[PartName(i)] = PartData(i);
        }
        WriteManifest();
        QObject::connect(&m_server, &QTcpServer::newConnection, [this]() {
            while (QTcpSocket* socket = m_server.nextPendingConnection()) {
                sockets.append(socket);
                QObject::connect(socket, &QTcpSocket::readyRead, [this, socket]() { Answer(socket); });
            }
        });
        m_server.listen(QHostAddress::LocalHost);
        qputenv("VEIL_SNAPSHOT_BASE_URL", Url().toUtf8());
    }
    ~ReleaseServer() { qunsetenv("VEIL_SNAPSHOT_BASE_URL"); }

    static QString PartName(int index) { return QStringLiteral("part%1.tar.zst").arg(index); }
    QString Url() const { return QStringLiteral("http://127.0.0.1:%1/release").arg(m_server.serverPort()); }

    void WriteManifest()
    {
        QJsonArray parts;
        qint64 total = 0;
        for (auto it = files.begin(); it != files.end(); ++it) {
            if (it.key() == "manifest.json") continue;
            QJsonObject part;
            part["file"] = it.key();
            part["bytes"] = it.value().size();
            part["sha256"] = QString(QCryptographicHash::hash(it.value(), QCryptographicHash::Sha256).toHex());
            parts.append(part);
            total += it.value().size();
        }
        QJsonObject manifest;
        manifest["height"] = 1234;
        manifest["compressed_bytes"] = total;
        manifest["parts"] = parts;
        files["manifest.json"] = QJsonDocument(manifest).toJson();
    }

    int OpenConnections() const
    {
        int open = 0;
        for (const QPointer<QTcpSocket>& socket : sockets) {
            if (socket && socket->state() == QAbstractSocket::ConnectedState) open++;
        }
        return open;
    }

    QMap<QString, QByteArray> files;
    bool canResume = true;
    bool redirect = false;    //!< send every request to another path first
    int cutPartsAfter = -1;   //!< close the connection after this many bytes
    int stallPartsAfter = -1; //!< send this many bytes, then nothing more
    QStringList requests;     //!< "name" or "name from offset"
    QList<QPointer<QTcpSocket>> sockets;

private:
    void Answer(QTcpSocket* socket)
    {
        QByteArray& request = m_buffers[socket];
        request += socket->readAll();
        if (!request.contains("\r\n\r\n")) return;
        const QString path = QString(request.split(' ').value(1));
        const QString name = path.section('/', -1);
        qint64 from = 0;
        for (const QByteArray& line : request.split('\n')) {
            if (line.toLower().startsWith("range: bytes=")) {
                from = line.trimmed().mid(13).split('-').value(0).toLongLong();
            }
        }
        m_buffers.remove(socket);

        if (redirect && path.startsWith("/release/")) {
            Finish(socket, "HTTP/1.1 302 Found\r\nLocation: /elsewhere/" + name.toUtf8() + "\r\nContent-Length: 0\r\n", QByteArray());
            return;
        }
        requests << (from > 0 ? QStringLiteral("%1 from %2").arg(name).arg(from) : name);
        if (!files.contains(name)) {
            Finish(socket, "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n", "not found");
            return;
        }
        QByteArray body = files.value(name);
        QByteArray head = "HTTP/1.1 200 OK\r\n";
        if (from > 0 && canResume) {
            head = "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes " + QByteArray::number(from) + "-" +
                   QByteArray::number(body.size() - 1) + "/" + QByteArray::number(body.size()) + "\r\n";
            body = body.mid(int(from));
        }
        head += "Content-Length: " + QByteArray::number(body.size()) + "\r\n";
        if (name != "manifest.json") {
            if (cutPartsAfter >= 0) body = body.left(cutPartsAfter);
            if (stallPartsAfter >= 0) {
                socket->write(head + "\r\n" + body.left(stallPartsAfter));
                return;
            }
        }
        Finish(socket, head, body);
    }

    void Finish(QTcpSocket* socket, const QByteArray& head, const QByteArray& body)
    {
        socket->write(head + "Connection: close\r\n\r\n" + body);
        socket->disconnectFromHost();
    }

    QTcpServer m_server;
    QMap<QTcpSocket*, QByteArray> m_buffers;
};

//! A downloader on its own thread, the way the wallet runs it.
class Download
{
public:
    explicit Download(const QString& stagingDir)
        : worker(new SnapshotDownloader(stagingDir, "main")),
          manifestReady(worker, &SnapshotDownloader::manifestReady),
          finished(worker, &SnapshotDownloader::downloadFinished),
          failed(worker, &SnapshotDownloader::failed),
          progress(worker, &SnapshotDownloader::progress)
    {
        worker->moveToThread(&m_thread);
        QObject::connect(&m_thread, &QThread::finished, worker, &QObject::deleteLater);
        m_thread.start();
    }
    ~Download() { Stop(); }

    void Stop()
    {
        m_thread.quit();
        m_thread.wait();
    }

    void Call(const char* slot) { QMetaObject::invokeMethod(worker, slot, Qt::QueuedConnection); }

    bool FetchManifest()
    {
        Call("fetchManifest");
        return Wait([this]() { return !manifestReady.isEmpty() || !failed.isEmpty(); }) && !manifestReady.isEmpty();
    }
    //! Runs the download until it finishes or fails. True if it finished.
    bool Run()
    {
        Call("startDownload");
        return Wait([this]() { return !finished.isEmpty() || !failed.isEmpty(); }) && !finished.isEmpty();
    }
    QString Error() const { return failed.isEmpty() ? QString() : failed.last().at(0).toString(); }
    qint64 DoneBytes() const { return progress.isEmpty() ? 0 : progress.last().at(0).toLongLong(); }

    template <typename Condition>
    static bool Wait(Condition condition, int ms = TIMEOUT_MS)
    {
        QElapsedTimer timer;
        timer.start();
        while (!condition() && timer.elapsed() < ms) QTest::qWait(10);
        return condition();
    }

    SnapshotDownloader* worker;
    QSignalSpy manifestReady;
    QSignalSpy finished;
    QSignalSpy failed;
    QSignalSpy progress;

private:
    QThread m_thread;
};

QByteArray FileContent(const QString& path)
{
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray();
}

void CreateFileWith(const QString& path, const QByteArray& data)
{
    QDir().mkpath(QFileInfo(path).path());
    QFile file(path);
    QVERIFY(file.open(QIODevice::WriteOnly));
    QCOMPARE(file.write(data), qint64(data.size()));
}

} // namespace

void SnapshotTests::initTestCase()
{
    if (!SnapshotDownloader::HaveCurl()) QSKIP("curl is not installed");
    // a proxy set for this session must not get between curl and the test server
    qputenv("no_proxy", "127.0.0.1");
}

void SnapshotTests::cleanupTestCase()
{
    qunsetenv("no_proxy");
}

void SnapshotTests::downloadsEveryPart()
{
    // more parts than download at once
    ReleaseServer server(9);
    QTemporaryDir dir;
    Download download(dir.path() + "/staging");
    QVERIFY2(download.FetchManifest(), qPrintable(download.Error()));
    QCOMPARE(download.manifestReady.at(0).at(0).toInt(), 1234);
    QCOMPARE(download.manifestReady.at(0).at(1).toLongLong(), qint64(9 * 300000));
    QVERIFY2(download.Run(), qPrintable(download.Error()));
    for (int i = 0; i < 9; i++) {
        QCOMPARE(FileContent(dir.path() + "/staging/" + ReleaseServer::PartName(i)), PartData(i));
    }
    QCOMPARE(download.DoneBytes(), qint64(9 * 300000));
    QCOMPARE(server.requests.size(), 10);

    // a second run finds everything in place and downloads nothing
    download.finished.clear();
    QVERIFY(download.Run());
    QCOMPARE(server.requests.size(), 10);
}

void SnapshotTests::followsRedirects()
{
    // GitHub redirects every release file to another address
    ReleaseServer server(2);
    server.redirect = true;
    QTemporaryDir dir;
    Download download(dir.path());
    QVERIFY2(download.FetchManifest(), qPrintable(download.Error()));
    QVERIFY2(download.Run(), qPrintable(download.Error()));
    QCOMPARE(FileContent(dir.path() + "/" + ReleaseServer::PartName(1)), PartData(1));
}

void SnapshotTests::resumesPartial()
{
    ReleaseServer server(2);
    QTemporaryDir dir;
    const QString path = dir.path() + "/" + ReleaseServer::PartName(0);
    CreateFileWith(path, PartData(0).left(123456));
    Download download(dir.path());
    QVERIFY2(download.FetchManifest(), qPrintable(download.Error()));
    QVERIFY2(download.Run(), qPrintable(download.Error()));
    QVERIFY(server.requests.contains(ReleaseServer::PartName(0) + " from 123456"));
    QCOMPARE(FileContent(path), PartData(0));
    QCOMPARE(download.DoneBytes(), qint64(2 * 300000));
}

void SnapshotTests::startsOverIfServerCannotResume()
{
    ReleaseServer server(2);
    server.canResume = false;
    QTemporaryDir dir;
    const QString path = dir.path() + "/" + ReleaseServer::PartName(0);
    CreateFileWith(path, PartData(0).left(123456));
    Download download(dir.path());
    QVERIFY2(download.FetchManifest(), qPrintable(download.Error()));
    QVERIFY2(download.Run(), qPrintable(download.Error()));
    QVERIFY(server.requests.contains(ReleaseServer::PartName(0) + " from 123456"));
    QVERIFY(server.requests.contains(ReleaseServer::PartName(0)));
    QCOMPARE(FileContent(path), PartData(0));
    QCOMPARE(download.DoneBytes(), qint64(2 * 300000));
}

void SnapshotTests::keepsPartialWhenInterrupted()
{
    ReleaseServer server(1);
    server.cutPartsAfter = 200000;
    QTemporaryDir dir;
    const QString path = dir.path() + "/" + ReleaseServer::PartName(0);
    Download download(dir.path());
    QVERIFY2(download.FetchManifest(), qPrintable(download.Error()));
    QVERIFY(!download.Run());
    QVERIFY2(download.Error().contains("run this again to resume"), qPrintable(download.Error()));
    QCOMPARE(FileContent(path), PartData(0).left(200000));

    server.cutPartsAfter = -1;
    download.failed.clear();
    QVERIFY2(download.Run(), qPrintable(download.Error()));
    QCOMPARE(server.requests.last(), ReleaseServer::PartName(0) + " from 200000");
    QCOMPARE(FileContent(path), PartData(0));
}

void SnapshotTests::rejectsDamagedPart()
{
    ReleaseServer server(2);
    server.files[ReleaseServer::PartName(1)][1000] = server.files[ReleaseServer::PartName(1)][1000] ^ 1;
    QTemporaryDir dir;
    Download download(dir.path());
    QVERIFY2(download.FetchManifest(), qPrintable(download.Error()));
    QVERIFY(!download.Run());
    QVERIFY2(download.Error().contains("failed checksum verification"), qPrintable(download.Error()));
    QVERIFY(!QFile::exists(dir.path() + "/" + ReleaseServer::PartName(1)));
}

void SnapshotTests::reportsMissingManifest()
{
    ReleaseServer server(1);
    server.files.remove("manifest.json");
    QTemporaryDir dir;
    Download download(dir.path());
    QVERIFY(!download.FetchManifest());
    QVERIFY2(download.Error().contains("404"), qPrintable(download.Error()));
}

void SnapshotTests::rejectsHostileManifest()
{
    // a file name may not lead out of the staging directory
    ReleaseServer server(0);
    server.files["../evil"] = "x";
    server.WriteManifest();
    QTemporaryDir dir;
    Download download(dir.path());
    QVERIFY(!download.FetchManifest());
    QVERIFY2(download.Error().contains("malformed"), qPrintable(download.Error()));
}

void SnapshotTests::cancelStopsCurl()
{
    ReleaseServer server(3);
    server.stallPartsAfter = 100000;
    QTemporaryDir dir;
    {
        Download download(dir.path());
        QVERIFY2(download.FetchManifest(), qPrintable(download.Error()));
        download.Call("startDownload");
        QVERIFY(Download::Wait([&]() {
            return SnapshotDownloader::StagingBytes(dir.path()) > 0 && server.OpenConnections() == 3;
        }));

        download.worker->requestCancel();
        download.Call("cancel");
        QVERIFY(Download::Wait([&]() { return !download.failed.isEmpty(); }));
        QCOMPARE(download.Error(), QString("cancelled"));
        QCOMPARE(download.failed.size(), 1);
        QVERIFY(Download::Wait([&]() { return server.OpenConnections() == 0; }));
    }
    QVERIFY(SnapshotDownloader::StagingBytes(dir.path()) > 0);

    // the next launch picks up from what was kept
    server.stallPartsAfter = -1;
    server.requests.clear();
    Download again(dir.path());
    QVERIFY2(again.FetchManifest(), qPrintable(again.Error()));
    QVERIFY2(again.Run(), qPrintable(again.Error()));
    QVERIFY(server.requests.join(' ').contains(" from "));
    for (int i = 0; i < 3; i++) {
        QCOMPARE(FileContent(dir.path() + "/" + ReleaseServer::PartName(i)), PartData(i));
    }
}

void SnapshotTests::destructionStopsCurl()
{
    ReleaseServer server(3);
    server.stallPartsAfter = 100000;
    QTemporaryDir dir;
    Download download(dir.path());
    QVERIFY2(download.FetchManifest(), qPrintable(download.Error()));
    download.Call("startDownload");
    QVERIFY(Download::Wait([&]() { return server.OpenConnections() == 3; }));
    QElapsedTimer timer;
    timer.start();
    download.Stop();
    QVERIFY(timer.elapsed() < 3000);
    QVERIFY(Download::Wait([&]() { return server.OpenConnections() == 0; }));
}

void SnapshotTests::reportsMissingCurl()
{
#ifdef WIN32
    QSKIP("Windows does not look curl up in the PATH");
#endif
    ReleaseServer server(1);
    QTemporaryDir dir;
    const QByteArray path = qgetenv("PATH");
    qputenv("PATH", dir.path().toUtf8());
    const bool found = SnapshotDownloader::HaveCurl();
    Download download(dir.path());
    const bool fetched = download.FetchManifest();
    qputenv("PATH", path);
    QVERIFY(!found);
    QVERIFY(!fetched);
    QVERIFY2(download.Error().contains("curl could not be started"), qPrintable(download.Error()));
}
