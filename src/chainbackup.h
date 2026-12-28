// Copyright (c) 2026 The Veil developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CHAINBACKUP_H
#define BITCOIN_CHAINBACKUP_H

#include <fs.h>

#include <stdint.h>
#include <string>

/**
 * Automatic backups of the local blockchain data (#527), and restoring from them when the
 * data can't be loaded (#538).
 *
 * A backup is taken at shutdown, after the chain state has been flushed and every database
 * closed, so it is always a consistent, known-good copy. It holds the block index
 * (blocks/index), the chain state (chainstate) and the zerocoin database (zerocoin). LevelDB
 * never changes its table files once written, so those are hard links where the file system
 * allows it, and only the small files LevelDB appends to are copied. The block files
 * (blk*.dat, rev*.dat) are only ever appended to, so they are hard links too; a backup
 * therefore takes little extra disk space beyond the parts of the databases that change.
 *
 * The wallet, the watch-only database and the indexes are never backed up or restored.
 *
 * Restoring puts the backed-up databases back and leaves the newer block files in place:
 * the restored block index only refers to data that was already in them when the backup
 * was taken. The node then catches up from the backup's tip, instead of resyncing or
 * reindexing from the start.
 */

static const bool DEFAULT_CHAINBACKUP = false;
static const int64_t DEFAULT_CHAINBACKUP_INTERVAL_HOURS = 24;

/** Where backups are kept: -chainbackupdir, or "chainbackup" in the data directory. */
fs::path GetChainBackupDir();

/** What a backup holds, from its info file. */
struct ChainBackupInfo {
    bool fValid = false;
    int nHeight = -1;
    std::string strBlockHash;
    int64_t nTime = 0;  //!< when the backup was taken
};

/** The backup in dir, if there is a complete one. */
ChainBackupInfo ReadChainBackupInfo(const fs::path& dir);
ChainBackupInfo ReadChainBackupInfo();

/**
 * Back up the block index, chain state and zerocoin database from datadir and blocksdir
 * into backupdir, replacing the previous backup only once the new one is complete. The
 * databases must be closed.
 */
bool CreateChainBackup(const fs::path& datadir, const fs::path& blocksdir, const fs::path& backupdir,
                       int nHeight, const std::string& strBlockHash, std::string& strError);

/**
 * Put the backup in backupdir back in place. The databases being replaced are moved into
 * backupdir/replaced (one set is kept), not deleted. Block files the backup has but the
 * data directory lacks are linked back. The databases must be closed.
 */
bool RestoreChainBackup(const fs::path& datadir, const fs::path& blocksdir, const fs::path& backupdir,
                        std::string& strError);

/**
 * Backups are only taken from a run that loaded and verified the chain, and not after a fatal
 * error (AbortNode), so a damaged chain never replaces a good backup.
 */
void SetChainBackupAllowed(bool fAllowed);

/** At shutdown, after the databases are closed: back up if -chainbackup is on and the last backup is old enough. */
void MaybeCreateChainBackupAtShutdown(int nHeight, const std::string& strBlockHash);

#endif // BITCOIN_CHAINBACKUP_H
