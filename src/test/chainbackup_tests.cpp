// Copyright (c) 2026 The Veil developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Issues #527 and #538: back up the blockchain databases and put them back when the
// live ones are damaged.

#include <chainbackup.h>
#include <dbwrapper.h>
#include <random.h>
#include <util/system.h>

#include <test/test_veil.h>

#include <boost/test/unit_test.hpp>

#include <fstream>

namespace {

struct ChainBackupSetup : public BasicTestingSetup {
    fs::path datadir, blocksdir, backupdir;

    ChainBackupSetup()
    {
        const fs::path root = GetDataDir() / strprintf("chainbackup_%s", GetRandHash().ToString().substr(0, 12));
        datadir = root / "data";
        blocksdir = datadir / "blocks";
        backupdir = root / "backup";
        fs::create_directories(blocksdir);
    }

    void Put(const fs::path& db, const std::string& key, const std::string& value)
    {
        CDBWrapper wrapper(db, 1 << 20, false, false, false);
        BOOST_REQUIRE(wrapper.Write(key, value, true));
    }

    bool Get(const fs::path& db, const std::string& key, std::string& value)
    {
        CDBWrapper wrapper(db, 1 << 20, false, false, false);
        return wrapper.Read(key, value);
    }

    void WriteFile(const fs::path& path, const std::string& contents)
    {
        std::ofstream f(path.string(), std::ios::binary | std::ios::app);
        f << contents;
    }

    std::string ReadFile(const fs::path& path)
    {
        std::ifstream f(path.string(), std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(chainbackup_tests, ChainBackupSetup)

BOOST_AUTO_TEST_CASE(backup_and_restore)
{
    // A "chain" at block 10: the three databases and a block file.
    Put(blocksdir / "index", "tip", "block10");
    Put(datadir / "chainstate", "best", "block10");
    Put(datadir / "zerocoin", "acc", "block10");
    WriteFile(blocksdir / "blk00000.dat", "blocks1-10;");
    // Not backed up or restored: the wallet and the watch-only database.
    Put(datadir / "watchonly", "addr", "one");

    BOOST_CHECK(!ReadChainBackupInfo(backupdir).fValid);
    std::string strError;
    BOOST_REQUIRE_MESSAGE(CreateChainBackup(datadir, blocksdir, backupdir, 10, "hash10", strError), strError);
    const ChainBackupInfo info = ReadChainBackupInfo(backupdir);
    BOOST_CHECK(info.fValid);
    BOOST_CHECK_EQUAL(info.nHeight, 10);
    BOOST_CHECK_EQUAL(info.strBlockHash, "hash10");
    BOOST_CHECK(!fs::exists(backupdir / "current" / "watchonly"));

    // The chain moves on to block 20: the databases change and the block file grows.
    Put(blocksdir / "index", "tip", "block20");
    Put(datadir / "chainstate", "best", "block20");
    Put(datadir / "zerocoin", "acc", "block20");
    WriteFile(blocksdir / "blk00000.dat", "blocks11-20;");
    Put(datadir / "watchonly", "addr", "two");

    // The backup still holds block 10, whatever happened to the live databases since.
    std::string value;
    BOOST_CHECK(Get(backupdir / "current" / "chainstate", "best", value));
    BOOST_CHECK_EQUAL(value, "block10");

    // Then the chain state is damaged: its CURRENT file names a manifest that isn't there.
    fs::remove(datadir / "chainstate" / "CURRENT");
    WriteFile(datadir / "chainstate" / "CURRENT", "MANIFEST-999999\n");
    fs::remove(blocksdir / "blk00000.dat"); // and a block file is lost
    BOOST_CHECK_THROW(Get(datadir / "chainstate", "best", value), dbwrapper_error);

    BOOST_REQUIRE_MESSAGE(RestoreChainBackup(datadir, blocksdir, backupdir, strError), strError);

    // The three databases are back at block 10 and open fine.
    BOOST_CHECK(Get(blocksdir / "index", "tip", value));
    BOOST_CHECK_EQUAL(value, "block10");
    BOOST_CHECK(Get(datadir / "chainstate", "best", value));
    BOOST_CHECK_EQUAL(value, "block10");
    BOOST_CHECK(Get(datadir / "zerocoin", "acc", value));
    BOOST_CHECK_EQUAL(value, "block10");
    // The lost block file is linked back from the backup; it still starts with the backed-up blocks.
    BOOST_CHECK_EQUAL(ReadFile(blocksdir / "blk00000.dat").substr(0, 11), "blocks1-10;");
    // The watch-only database is left as it was.
    BOOST_CHECK(Get(datadir / "watchonly", "addr", value));
    BOOST_CHECK_EQUAL(value, "two");
    // The damaged databases were kept, not deleted.
    BOOST_CHECK(fs::exists(backupdir / "replaced" / "chainstate"));
    BOOST_CHECK(fs::exists(backupdir / "replaced" / "blocks" / "index"));

    // Restoring didn't use up the backup: it can be restored again.
    BOOST_CHECK(ReadChainBackupInfo(backupdir).fValid);
    Put(datadir / "chainstate", "best", "block15");
    BOOST_REQUIRE_MESSAGE(RestoreChainBackup(datadir, blocksdir, backupdir, strError), strError);
    BOOST_CHECK(Get(datadir / "chainstate", "best", value));
    BOOST_CHECK_EQUAL(value, "block10");

    // A new backup replaces the old one and clears what the restore set aside.
    Put(datadir / "chainstate", "best", "block30");
    BOOST_REQUIRE_MESSAGE(CreateChainBackup(datadir, blocksdir, backupdir, 30, "hash30", strError), strError);
    BOOST_CHECK_EQUAL(ReadChainBackupInfo(backupdir).nHeight, 30);
    BOOST_CHECK(Get(backupdir / "current" / "chainstate", "best", value));
    BOOST_CHECK_EQUAL(value, "block30");
    BOOST_CHECK(!fs::exists(backupdir / "replaced"));
    BOOST_CHECK(!fs::exists(backupdir / "new"));
    BOOST_CHECK(!fs::exists(backupdir / "old"));
}

BOOST_AUTO_TEST_CASE(nothing_to_restore)
{
    std::string strError;
    BOOST_CHECK(!RestoreChainBackup(datadir, blocksdir, backupdir, strError));
    BOOST_CHECK(!strError.empty());
    // Nor anything to back up yet: the previous backup (none) is left alone.
    BOOST_CHECK(!CreateChainBackup(datadir, blocksdir, backupdir, 1, "hash1", strError));
    BOOST_CHECK(!ReadChainBackupInfo(backupdir).fValid);
}

BOOST_AUTO_TEST_SUITE_END()
