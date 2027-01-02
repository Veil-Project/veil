// Copyright (c) 2026 The Veil developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainbackup.h>

#include <tinyformat.h>
#include <util/system.h>
#include <util/time.h>

#include <boost/version.hpp>

#include <atomic>
#include <fstream>
#include <vector>

static std::atomic<bool> g_chain_backup_allowed{false};

void SetChainBackupAllowed(bool fAllowed)
{
    g_chain_backup_allowed = fAllowed;
}

/** The LevelDB databases a backup holds, relative to the data directory. */
static const char* const CHAINBACKUP_DATABASES[] = {"chainstate", "zerocoin"};
/** The block index lives in the blocks directory, unless -blocksdir moves the block files. */
static const char* const CHAINBACKUP_BLOCK_INDEX = "index";

static const char* const CHAINBACKUP_CURRENT = "current";
static const char* const CHAINBACKUP_NEW = "new";
static const char* const CHAINBACKUP_OLD = "old";
static const char* const CHAINBACKUP_REPLACED = "replaced";
static const char* const CHAINBACKUP_INFO = "backup.info";

fs::path GetChainBackupDir()
{
    if (gArgs.IsArgSet("-chainbackupdir"))
        return fs::absolute(gArgs.GetArg("-chainbackupdir", ""));
    return GetDataDir() / "chainbackup";
}

static void CopyFileOver(const fs::path& from, const fs::path& to)
{
#if BOOST_VERSION >= 107400
    fs::copy_file(from, to, fs::copy_options::overwrite_existing);
#else
    fs::copy_file(from, to, fs::copy_option::overwrite_if_exists);
#endif
}

/** Hard link, or copy where the file system can't link (e.g. another volume). */
static void LinkOrCopy(const fs::path& from, const fs::path& to)
{
    boost::system::error_code ec;
    fs::create_hard_link(from, to, ec);
    if (ec)
        CopyFileOver(from, to);
}

/** LevelDB table files are written once and never changed; everything else it appends to or rewrites. */
static bool IsImmutableLevelDBFile(const fs::path& file)
{
    const std::string ext = file.extension().string();
    return ext == ".ldb" || ext == ".sst";
}

/** Copy a closed LevelDB database: link the table files, copy the rest, skip the lock file. */
static void CopyDatabase(const fs::path& from, const fs::path& to)
{
    fs::create_directories(to);
    for (fs::directory_iterator it(from); it != fs::directory_iterator(); ++it) {
        if (!fs::is_regular_file(it->status()))
            continue;
        const fs::path& file = it->path();
        if (file.filename() == "LOCK")
            continue;
        if (IsImmutableLevelDBFile(file))
            LinkOrCopy(file, to / file.filename());
        else
            CopyFileOver(file, to / file.filename());
    }
}

static bool IsBlockFile(const fs::path& file)
{
    const std::string name = file.filename().string();
    return (name.compare(0, 3, "blk") == 0 || name.compare(0, 3, "rev") == 0) && file.extension() == ".dat";
}

/** The block index directory for these data and blocks directories, as CBlockTreeDB opens it. */
static fs::path BlockIndexDir(const fs::path& datadir, const fs::path& blocksdir)
{
    return gArgs.IsArgSet("-blocksdir") ? datadir / "blocks" / CHAINBACKUP_BLOCK_INDEX : blocksdir / CHAINBACKUP_BLOCK_INDEX;
}

ChainBackupInfo ReadChainBackupInfo(const fs::path& dir)
{
    ChainBackupInfo info;
    std::ifstream file((dir / CHAINBACKUP_CURRENT / CHAINBACKUP_INFO).string());
    if (!file)
        return info;
    std::string key;
    while (file >> key) {
        if (key == "height")
            file >> info.nHeight;
        else if (key == "hash")
            file >> info.strBlockHash;
        else if (key == "time")
            file >> info.nTime;
        else if (key == "complete")
            info.fValid = true;
    }
    info.fValid = info.fValid && info.nHeight >= 0 && !info.strBlockHash.empty();
    return info;
}

ChainBackupInfo ReadChainBackupInfo()
{
    return ReadChainBackupInfo(GetChainBackupDir());
}

bool CreateChainBackup(const fs::path& datadir, const fs::path& blocksdir, const fs::path& backupdir,
                       int nHeight, const std::string& strBlockHash, std::string& strError)
{
    const fs::path pathNew = backupdir / CHAINBACKUP_NEW;
    try {
        fs::remove_all(pathNew);
        fs::create_directories(pathNew);

        const fs::path indexDir = BlockIndexDir(datadir, blocksdir);
        if (!fs::is_directory(indexDir) || !fs::is_directory(datadir / "chainstate")) {
            strError = "there is no block index or chain state to back up";
            fs::remove_all(pathNew);
            return false;
        }
        CopyDatabase(indexDir, pathNew / "blocks" / CHAINBACKUP_BLOCK_INDEX);
        for (const char* db : CHAINBACKUP_DATABASES) {
            if (fs::is_directory(datadir / db))
                CopyDatabase(datadir / db, pathNew / db);
        }

        // Block files: links where possible. If they can't be linked (another volume), leave them
        // out rather than copy gigabytes; a restore then uses the block files already in place.
        fs::create_directories(pathNew / "blocks");
        bool fLinkedAll = true;
        for (fs::directory_iterator it(blocksdir); it != fs::directory_iterator(); ++it) {
            if (!fs::is_regular_file(it->status()) || !IsBlockFile(it->path()))
                continue;
            boost::system::error_code ec;
            fs::create_hard_link(it->path(), pathNew / "blocks" / it->path().filename(), ec);
            if (ec)
                fLinkedAll = false;
        }
        if (!fLinkedAll)
            LogPrintf("Chain backup: some block files couldn't be hard linked, so they aren't in the backup\n");

        {
            std::ofstream info((pathNew / CHAINBACKUP_INFO).string());
            info << "height " << nHeight << "\n"
                 << "hash " << strBlockHash << "\n"
                 << "time " << GetTime() << "\n"
                 << "complete\n";
            if (!info) {
                strError = "can't write the backup's info file";
                fs::remove_all(pathNew);
                return false;
            }
        }

        // Swap in the new backup: current -> old, new -> current, then drop old.
        const fs::path pathCurrent = backupdir / CHAINBACKUP_CURRENT;
        const fs::path pathOld = backupdir / CHAINBACKUP_OLD;
        fs::remove_all(pathOld);
        if (fs::exists(pathCurrent))
            fs::rename(pathCurrent, pathOld);
        fs::rename(pathNew, pathCurrent);
        fs::remove_all(pathOld);
        // A successful backup means the data it replaced on an earlier restore is no longer needed.
        fs::remove_all(backupdir / CHAINBACKUP_REPLACED);
    } catch (const fs::filesystem_error& e) {
        strError = e.what();
        boost::system::error_code ec;
        fs::remove_all(pathNew, ec);
        return false;
    }
    return true;
}

bool RestoreChainBackup(const fs::path& datadir, const fs::path& blocksdir, const fs::path& backupdir,
                        std::string& strError)
{
    const fs::path pathCurrent = backupdir / CHAINBACKUP_CURRENT;
    if (!ReadChainBackupInfo(backupdir).fValid) {
        strError = "there is no complete chain backup";
        return false;
    }
    const fs::path pathReplaced = backupdir / CHAINBACKUP_REPLACED;
    try {
        fs::remove_all(pathReplaced);
        fs::create_directories(pathReplaced / "blocks");

        // Move the databases being replaced out of the way, keeping them.
        const fs::path indexDir = BlockIndexDir(datadir, blocksdir);
        if (fs::exists(indexDir))
            fs::rename(indexDir, pathReplaced / "blocks" / CHAINBACKUP_BLOCK_INDEX);
        for (const char* db : CHAINBACKUP_DATABASES) {
            if (fs::exists(datadir / db))
                fs::rename(datadir / db, pathReplaced / db);
        }

        // Put the backed-up databases in place. Copies, not links, of the files LevelDB changes.
        CopyDatabase(pathCurrent / "blocks" / CHAINBACKUP_BLOCK_INDEX, indexDir);
        for (const char* db : CHAINBACKUP_DATABASES) {
            if (fs::is_directory(pathCurrent / db))
                CopyDatabase(pathCurrent / db, datadir / db);
        }

        // Link back any block file that has gone missing since the backup.
        fs::create_directories(blocksdir);
        if (fs::is_directory(pathCurrent / "blocks")) {
            for (fs::directory_iterator it(pathCurrent / "blocks"); it != fs::directory_iterator(); ++it) {
                if (!fs::is_regular_file(it->status()) || !IsBlockFile(it->path()))
                    continue;
                const fs::path live = blocksdir / it->path().filename();
                if (!fs::exists(live))
                    LinkOrCopy(it->path(), live);
            }
        }
    } catch (const fs::filesystem_error& e) {
        strError = e.what();
        return false;
    }
    return true;
}

void MaybeCreateChainBackupAtShutdown(int nHeight, const std::string& strBlockHash)
{
    if (!gArgs.GetBoolArg("-chainbackup", DEFAULT_CHAINBACKUP) || gArgs.GetArg("-prune", 0) != 0 || nHeight < 0)
        return;
    if (!g_chain_backup_allowed) {
        LogPrintf("Chain backup: skipped, this run didn't load the chain cleanly or stopped on an error\n");
        return;
    }

    const fs::path backupdir = GetChainBackupDir();
    const ChainBackupInfo info = ReadChainBackupInfo(backupdir);
    const int64_t nInterval = std::max<int64_t>(0, gArgs.GetArg("-chainbackupinterval", DEFAULT_CHAINBACKUP_INTERVAL_HOURS)) * 60 * 60;
    if (info.fValid && GetTime() - info.nTime < nInterval) {
        LogPrintf("Chain backup: the last one (block %d) is recent enough, not making a new one\n", info.nHeight);
        return;
    }

    LogPrintf("Chain backup: backing up the block index and chain state at block %d to %s\n", nHeight, backupdir.string());
    const int64_t nStart = GetTimeMillis();
    std::string strError;
    if (CreateChainBackup(GetDataDir(), GetBlocksDir(), backupdir, nHeight, strBlockHash, strError))
        LogPrintf("Chain backup: done in %dms\n", GetTimeMillis() - nStart);
    else
        LogPrintf("Chain backup: failed, keeping the previous backup: %s\n", strError);
}
