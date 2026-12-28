// Copyright (c) 2026 The Veil developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Issue #708: the log says why a block was orphaned. Builds a fork on the test
// chain and checks the "Orphaned block" lines for each case: a block that lost a
// race at the same height, one that arrived after the chain had moved on, one
// built on a block that isn't on the best chain, and the block a reorganization
// replaces.

#include <test/test_veil.h>

#include <chainparams.h>
#include <consensus/validation.h>
#include <logging.h>
#include <miner.h>
#include <pow.h>
#include <util/system.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <fstream>
#include <sstream>

namespace {

struct OrphanLogSetup : public TestChain100Setup {
    fs::path m_log_path;
    std::streamoff m_read_from{0};

    OrphanLogSetup()
    {
        // The tests don't log by default; log to a file of our own and read it back.
        m_log_path = GetDataDir() / "orphan_log_tests.log";
        LogInstance().m_file_path = m_log_path;
        LogInstance().m_print_to_file = true;
        BOOST_REQUIRE(LogInstance().OpenDebugLog());
    }

    ~OrphanLogSetup()
    {
        LogInstance().m_print_to_file = false;
    }

    //! The log lines written since the last call that contain "Orphaned block" or "Reorganizing".
    std::vector<std::string> NewOrphanLines()
    {
        std::ifstream file(m_log_path.string());
        file.seekg(m_read_from);
        std::vector<std::string> lines;
        std::string line;
        while (std::getline(file, line)) {
            if (line.find("Orphaned block") != std::string::npos || line.find("Reorganizing") != std::string::npos)
                lines.push_back(line);
        }
        file.clear();
        file.seekg(0, std::ios::end);
        m_read_from = file.tellg();
        for (const auto& l : lines)
            BOOST_TEST_MESSAGE(l);
        return lines;
    }

    //! A block on the current tip, as CreateAndProcessBlock makes it, but not processed.
    std::shared_ptr<const CBlock> CreateBlock(const CScript& scriptPubKey)
    {
        const CChainParams& chainparams = Params();
        std::unique_ptr<CBlockTemplate> pblocktemplate = BlockAssembler(chainparams).CreateNewBlock(scriptPubKey);
        CBlock& block = pblocktemplate->block;
        block.vtx.resize(1);
        unsigned int extraNonce = 0;
        IncrementExtraNonce(&block, chainActive.Height(), extraNonce);
        while (!CheckProofOfWork(block.GetX16RTPoWHash(), block.nBits, chainparams.GetConsensus()))
            ++block.nNonce;
        return std::make_shared<const CBlock>(block);
    }

    CBlockIndex* Index(const uint256& hash)
    {
        LOCK(cs_main);
        return LookupBlockIndex(hash);
    }
};

bool Contains(const std::string& line, const std::string& text)
{
    return line.find(text) != std::string::npos;
}

std::string Lines(const std::vector<std::string>& lines)
{
    std::ostringstream ss;
    for (const auto& l : lines)
        ss << "\n  " << l;
    return ss.str();
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(orphan_log_tests, OrphanLogSetup)

BOOST_AUTO_TEST_CASE(orphaned_blocks_say_why)
{
    // Two different scripts, so blocks at the same height on the same parent differ.
    const CScript scriptA = CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG;
    const CScript scriptB = CScript() << OP_TRUE;
    const CScript scriptC = CScript() << OP_1 << OP_DROP << OP_TRUE;

    NewOrphanLines(); // skip the setup's blocks

    // P is the tip. T and U are built on P but held back; B1 is mined on P first.
    const std::shared_ptr<const CBlock> pblockT = CreateBlock(scriptB);
    const std::shared_ptr<const CBlock> pblockU = CreateBlock(scriptC);
    const CBlock blockB1 = CreateAndProcessBlock({}, scriptA);
    BOOST_CHECK(NewOrphanLines().empty()); // extending the tip orphans nothing

    // T arrives at the same height: same work, and B1 arrived first.
    BOOST_REQUIRE(ProcessNewBlock(Params(), pblockT, true, nullptr));
    {
        const auto lines = NewOrphanLines();
        BOOST_REQUIRE_MESSAGE(lines.size() == 1, Lines(lines));
        BOOST_CHECK(Contains(lines[0], "Orphaned block " + pblockT->GetHash().ToString()));
        BOOST_CHECK(Contains(lines[0], "same work as the tip " + blockB1.GetHash().ToString()));
        BOOST_CHECK(Contains(lines[0], "arrived first"));
    }

    // Mine B2 on B1. U then arrives, on P, which is still on the best chain, but the
    // chain has moved past U's height.
    const CBlock blockB2 = CreateAndProcessBlock({}, scriptA);
    BOOST_CHECK(NewOrphanLines().empty());
    BOOST_REQUIRE(ProcessNewBlock(Params(), pblockU, true, nullptr));
    {
        const auto lines = NewOrphanLines();
        BOOST_REQUIRE_MESSAGE(lines.size() == 1, Lines(lines));
        BOOST_CHECK(Contains(lines[0], "Orphaned block " + pblockU->GetHash().ToString()));
        BOOST_CHECK(Contains(lines[0], "less work than the tip " + blockB2.GetHash().ToString()));
        BOOST_CHECK(Contains(lines[0], "the best chain moved on before it arrived"));
    }

    // Move the tip to T by invalidating B1 (T arrived before U). Hold back T2, built on T.
    CBlockIndex* pindexB1 = Index(blockB1.GetHash());
    {
        CValidationState state;
        BOOST_REQUIRE(InvalidateBlock(state, Params(), pindexB1));
        BOOST_REQUIRE(ActivateBestChain(state, Params()));
    }
    BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == pblockT->GetHash());
    const std::shared_ptr<const CBlock> pblockT2 = CreateBlock(scriptB);
    NewOrphanLines();

    // Let B1 and B2 back in: their chain has more work, so T is replaced in a reorganization.
    {
        LOCK(cs_main);
        ResetBlockFailureFlags(pindexB1);
    }
    {
        CValidationState state;
        BOOST_REQUIRE(ActivateBestChain(state, Params()));
    }
    BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == blockB2.GetHash());
    {
        const auto lines = NewOrphanLines();
        BOOST_REQUIRE_MESSAGE(lines.size() == 2, Lines(lines));
        BOOST_CHECK(Contains(lines[0], "Reorganizing: 1 block(s)"));
        BOOST_CHECK(Contains(lines[0], "chain ending in " + blockB2.GetHash().ToString()));
        BOOST_CHECK(Contains(lines[0], "which has more work"));
        BOOST_CHECK(Contains(lines[1], "Orphaned block " + pblockT->GetHash().ToString()));
        BOOST_CHECK(Contains(lines[1], "replaced by the other chain in a reorganization"));
    }

    // Mine B3. T2 then arrives: it builds on T, which isn't on the best chain, and has less work.
    const CBlock blockB3 = CreateAndProcessBlock({}, scriptA);
    NewOrphanLines();
    BOOST_REQUIRE(ProcessNewBlock(Params(), pblockT2, true, nullptr));
    {
        const auto lines = NewOrphanLines();
        BOOST_REQUIRE_MESSAGE(lines.size() == 1, Lines(lines));
        BOOST_CHECK(Contains(lines[0], "Orphaned block " + pblockT2->GetHash().ToString()));
        BOOST_CHECK(Contains(lines[0], "it builds on " + pblockT->GetHash().ToString()));
        BOOST_CHECK(Contains(lines[0], "less work than the tip " + blockB3.GetHash().ToString()));
    }
}

BOOST_AUTO_TEST_SUITE_END()
