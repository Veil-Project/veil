// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addrdb.h>

#include <addrman.h>
#include <chainparams.h>
#include <clientversion.h>
#include <cstdint>
#include <hash.h>
#include <random.h>
#include <streams.h>
#include <tinyformat.h>
#include <util/system.h>

namespace {

template <typename Stream, typename Data>
bool SerializeDB(Stream& stream, const Data& data)
{
    // Write and commit header, data
    try {
        // Hash with the stream's own version, so data serialized in the
        // BIP155 encoding hashes the bytes actually written.
        CHashWriter hasher(SER_DISK, stream.GetVersion());
        stream << Params().MessageStart() << data;
        hasher << Params().MessageStart() << data;
        stream << hasher.GetHash();
    } catch (const std::exception& e) {
        return error("%s: Serialize or I/O error - %s", __func__, e.what());
    }

    return true;
}

template <typename Data>
bool SerializeFileDB(const std::string& prefix, const fs::path& path, const Data& data, int version = CLIENT_VERSION)
{
    // Generate random temporary filename
    uint16_t randv = 0;
    GetRandBytes((unsigned char*)&randv, sizeof(randv));
    std::string tmpfn = strprintf("%s.%04x", prefix, randv);

    // open temp output file, and associate with CAutoFile
    fs::path pathTmp = GetDataDir() / tmpfn;
    FILE *file = fsbridge::fopen(pathTmp, "wb");
    CAutoFile fileout(file, SER_DISK, version);
    if (fileout.IsNull())
        return error("%s: Failed to open file %s", __func__, pathTmp.string());

    // Serialize
    if (!SerializeDB(fileout, data)) return false;
    if (!FileCommit(fileout.Get()))
        return error("%s: Failed to flush file %s", __func__, pathTmp.string());
    fileout.fclose();

    // replace existing file, if any, with new file
    if (!RenameOver(pathTmp, path))
        return error("%s: Rename-into-place failed", __func__);

    return true;
}

template <typename Stream, typename Data>
bool DeserializeDB(Stream& stream, Data& data, bool fCheckSum = true)
{
    try {
        CHashVerifier<Stream> verifier(&stream);
        // de-serialize file header (network specific magic number) and ..
        unsigned char pchMsgTmp[4];
        verifier >> pchMsgTmp;
        // ... verify the network matches ours
        if (memcmp(pchMsgTmp, Params().MessageStart(), sizeof(pchMsgTmp)))
            return error("%s: Invalid network magic number", __func__);

        // de-serialize data
        verifier >> data;

        // verify checksum
        if (fCheckSum) {
            uint256 hashTmp;
            stream >> hashTmp;
            if (hashTmp != verifier.GetHash()) {
                return error("%s: Checksum mismatch, data corrupted", __func__);
            }
        }
    }
    catch (const std::exception& e) {
        return error("%s: Deserialize or I/O error - %s", __func__, e.what());
    }

    return true;
}

template <typename Data>
bool DeserializeFileDB(const fs::path& path, Data& data, int version = CLIENT_VERSION)
{
    // open input file, and associate with CAutoFile
    FILE *file = fsbridge::fopen(path, "rb");
    CAutoFile filein(file, SER_DISK, version);
    if (filein.IsNull())
        return error("%s: Failed to open file %s", __func__, path.string());

    return DeserializeDB(filein, data);
}

}

CBanDB::CBanDB()
{
    pathBanlist = GetDataDir() / "banlist.dat";
    pathBanlistAddrV2 = GetDataDir() / "banlist_addrv2.dat";
}

// banlist.dat keeps the legacy encoding, so it stays readable by earlier
// releases. Bans that encoding cannot represent (Tor v3 and other BIP155-only
// networks) would be flattened to an empty address there, so they are kept in
// banlist_addrv2.dat, written in the BIP155 encoding.
bool CBanDB::Write(const banmap_t& banSet)
{
    banmap_t legacy, addrv2;
    for (const auto& entry : banSet) {
        (entry.first.IsAddrV1Compatible() ? legacy : addrv2).insert(entry);
    }
    const bool ok = SerializeFileDB("banlist", pathBanlist, legacy);
    if (addrv2.empty()) {
        if (fs::exists(pathBanlistAddrV2)) fs::remove(pathBanlistAddrV2);
        return ok;
    }
    return SerializeFileDB("banlist_addrv2", pathBanlistAddrV2, addrv2, CLIENT_VERSION | ADDRV2_FORMAT) && ok;
}

bool CBanDB::Read(banmap_t& banSet)
{
    if (!DeserializeFileDB(pathBanlist, banSet)) return false;
    if (fs::exists(pathBanlistAddrV2)) {
        banmap_t addrv2;
        if (DeserializeFileDB(pathBanlistAddrV2, addrv2, CLIENT_VERSION | ADDRV2_FORMAT)) {
            banSet.insert(addrv2.begin(), addrv2.end());
        } else {
            LogPrintf("Invalid %s, ignoring the bans in it\n", pathBanlistAddrV2.filename().string());
        }
    }
    return true;
}

CAddrDB::CAddrDB()
{
    pathAddr = GetDataDir() / "peers.dat";
}

bool CAddrDB::Write(const CAddrMan& addr)
{
    return SerializeFileDB("peers", pathAddr, addr);
}

bool CAddrDB::Read(CAddrMan& addr)
{
    return DeserializeFileDB(pathAddr, addr);
}

bool CAddrDB::Read(CAddrMan& addr, CDataStream& ssPeers)
{
    bool ret = DeserializeDB(ssPeers, addr, false);
    if (!ret) {
        // Ensure addrman is left in a clean state
        addr.Clear();
    }
    return ret;
}
