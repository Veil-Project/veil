// Copyright (c) 2018-2019 Veil developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <timedata.h>
#include "dandelioninventory.h"

#include <algorithm>

namespace veil {

DandelionInventory dandelion;

bool SelectDandelionNextHop(const std::vector<int64_t>& vNodeIds, int64_t nNodeIDFrom, int64_t& nNodeIDOut)
{
    // Choose a random peer other than the one the tx came from. Return false (skip this round)
    // when no eligible peer exists, rather than looping forever on a single origin-only peer or
    // indexing an empty list out of range.
    std::vector<int64_t> vEligible;
    vEligible.reserve(vNodeIds.size());
    for (int64_t id : vNodeIds) {
        if (id != nNodeIDFrom)
            vEligible.push_back(id);
    }
    if (vEligible.empty())
        return false;
    nNodeIDOut = vEligible[GetRandInt(static_cast<int>(vEligible.size()))];
    return true;
}

void DandelionInventory::Add(const uint256& hashInventory, const int64_t& nTimeStemEnd, const int64_t& nNodeIDFrom)
{
    Stem stem;
    // Clamp the stem end time so a peer-supplied value cannot pin an entry in the stem phase
    // indefinitely; the honest stem window is nDefaultStemTime.
    int64_t nNow = GetAdjustedTime();
    stem.nTimeStemEnd = std::max(nNow, std::min(nTimeStemEnd, nNow + nDefaultStemTime));
    stem.nNodeIDFrom = nNodeIDFrom;
    mapStemInventory.emplace(std::make_pair(hashInventory, stem));
}

int64_t DandelionInventory::GetTimeStemPhaseEnd(const uint256& hashObject) const
{
    if (!mapStemInventory.count(hashObject))
        return 0;

    return mapStemInventory.at(hashObject).nTimeStemEnd;
}

bool DandelionInventory::IsFromNode(const uint256& hash, const int64_t nNodeID) const
{
    if (!mapStemInventory.count(hash))
        return false;

    return mapStemInventory.at(hash).nNodeIDFrom == nNodeID;
}

bool DandelionInventory::IsInStemPhase(const uint256& hash) const
{
    if (!mapStemInventory.count(hash))
        return false;

    // In the stem phase while the end time is still in the future (this was inverted, which made
    // IsInStemPhase always false and silently disabled stem routing, fluffing every tx from its origin).
    return GetAdjustedTime() < mapStemInventory.at(hash).nTimeStemEnd;
}

//Only send to a node that requests the tx if the inventory was broadcast to this node
bool DandelionInventory::IsNodePendingSend(const uint256& hashInventory, const int64_t nNodeID)
{
    if (!mapStemInventory.count(hashInventory))
        return true;

    // Serve the stem transaction only to the peer we actually relayed it to, and only once we
    // have relayed it. Checking fSent first means a peer whose id happens to be 0 is not served
    // the transaction merely because nNodeIDSentTo still holds its default value.
    const Stem& stem = mapStemInventory.at(hashInventory);
    return stem.fSent && stem.nNodeIDSentTo == nNodeID;
}

bool DandelionInventory::IsSent(const uint256& hash) const
{
    //Assume that if it is not here, then it is sent
    if (!mapStemInventory.count(hash))
        return true;

    return mapStemInventory.at(hash).fSent;
}

void DandelionInventory::SetInventorySent(const uint256& hash, const int64_t nNodeID)
{
    if (!mapStemInventory.count(hash))
        return;
    mapStemInventory.at(hash).nNodeIDSentTo = nNodeID;
    mapStemInventory.at(hash).fSent = true;
    setPendingSend.erase(hash);
    mapNodeToSentTo.erase(hash);
}

bool DandelionInventory::IsQueuedToSend(const uint256& hashObject) const
{
    //If no knowledge of this hash, then assume safe to send
    if (!mapStemInventory.count(hashObject))
        return true;

    return static_cast<bool>(setPendingSend.count(hashObject));
}

void DandelionInventory::MarkSent(const uint256& hash)
{
    mapStemInventory.erase(hash);
    setPendingSend.erase(hash);
    mapNodeToSentTo.erase(hash);
}

void DandelionInventory::Process(const std::vector<CNode*>& vNodes)
{
    //Clear all the old node destinations
    mapNodeToSentTo.clear();
    auto mapStem = mapStemInventory;
    for (auto mi : mapStem) {
        auto hash = mi.first;
        auto stem = mi.second;

        //If in the fluff phase, remove from this tracker
        if (stem.nTimeStemEnd < GetAdjustedTime()) {
            mapStemInventory.erase(mi.first);
            setPendingSend.erase(mi.first);
            continue;
        }

        //Already marked this to send
        if (setPendingSend.count(mi.first))
            continue;

        //If rolled recently, then wait
        if (GetAdjustedTime() - stem.nTimeLastRoll < 5)
            continue;
        mapStemInventory.at(hash).nTimeLastRoll = GetAdjustedTime();

        //Set the index to send to: choose a random peer other than the one the tx came from.
        //If no eligible peer exists (e.g. only the origin is connected, or the peer list is empty)
        //skip this entry until the next round rather than looping forever or indexing out of range.
        //The old code used GetRandInt(vNodes.size() - 1) with a do/while on the origin id, which
        //never terminated with a single eligible peer and underflowed on an empty peer list.
        std::vector<int64_t> vNodeIds;
        vNodeIds.reserve(vNodes.size());
        for (CNode* pnode : vNodes)
            vNodeIds.push_back(pnode->GetId());
        int64_t nNodeID;
        if (!SelectDandelionNextHop(vNodeIds, stem.nNodeIDFrom, nNodeID))
            continue;
        mapNodeToSentTo.insert(std::make_pair(hash, nNodeID));

        // Randomly decide to send this if it is in stem phase
        auto n = GetRandInt(3);
        if (n == 1)
            setPendingSend.emplace(hash);
    }
}

    bool DandelionInventory::IsCorrectNodeToSend(const uint256& hash, const int64_t nNodeID)
    {
        // Use find() rather than operator[]: a missing entry (no next hop chosen for this hash
        // this round) must mean "do not send to anyone yet", not "send to node 0". operator[]
        // would insert a default-constructed 0 and wrongly authorise relay to the peer with id 0.
        auto it = mapNodeToSentTo.find(hash);
        return it != mapNodeToSentTo.end() && it->second == nNodeID;
    }

}

