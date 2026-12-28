// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <cstdint>
#include <netaddress.h>
#include <crypto/sha3.h>
#include <hash.h>
#include <util/strencodings.h>
#include <tinyformat.h>

#include <algorithm>

// NOTE (BIP155/2B.1): m_addr replaces the former `unsigned char ip[16]`. For
// every address type supported here it is held at exactly ADDR_IPV6_SIZE (16)
// bytes in the same IPv6-mapped/onioncat/internal layout as before, so all of
// the logic below is byte-for-byte unchanged; only the storage container
// differs. Longer addresses (Tor v3 = 32 bytes) are added additively later.

static const unsigned char pchIPv4[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
static const unsigned char pchOnionCat[] = {0xFD,0x87,0xD8,0x7E,0xEB,0x43};

// 0xFD + sha256("veil")[0:5]
static const unsigned char g_internal_prefix[] = { 0xFD, 0x6B, 0x88, 0xC0, 0x87, 0x24 };

// Tor v3 (.onion) address helpers. A v3 address encodes, in base32:
//   pubkey(32) || checksum(2) || version(1), where
//   checksum = SHA3-256(".onion checksum" || pubkey || version)[:2], version = 3.
namespace torv3 {
static constexpr size_t CHECKSUM_LEN = 2;
static const uint8_t VERSION[] = {3};
static constexpr size_t TOTAL_LEN = ADDR_TORV3_SIZE + CHECKSUM_LEN + sizeof(VERSION);

static void Checksum(Span<const uint8_t> addr_pubkey, uint8_t (&checksum)[CHECKSUM_LEN])
{
    static const unsigned char prefix[] = ".onion checksum";
    static constexpr size_t prefix_len = 15; // strlen(prefix), excluding the NUL

    SHA3_256 hasher;
    hasher.Write(MakeSpan(prefix).first(prefix_len));
    hasher.Write(addr_pubkey);
    hasher.Write(MakeSpan(VERSION));

    uint8_t checksum_full[SHA3_256::OUTPUT_SIZE];
    hasher.Finalize(MakeSpan(checksum_full));
    memcpy(checksum, checksum_full, CHECKSUM_LEN);
}
} // namespace torv3

CNetAddr::CNetAddr()
{
    m_addr.assign(ADDR_IPV6_SIZE, 0);
    scopeId = 0;
}

void CNetAddr::SetIP(const CNetAddr& ipIn)
{
    m_addr = ipIn.m_addr;
}

void CNetAddr::SetRaw(Network network, const uint8_t *ip_in)
{
    m_addr.assign(ADDR_IPV6_SIZE, 0);
    switch(network)
    {
        case NET_IPV4:
            memcpy(m_addr.data(), pchIPv4, 12);
            memcpy(m_addr.data()+12, ip_in, 4);
            break;
        case NET_IPV6:
            memcpy(m_addr.data(), ip_in, 16);
            break;
        default:
            assert(!"invalid network");
    }
}

bool CNetAddr::SetInternal(const std::string &name)
{
    if (name.empty()) {
        return false;
    }
    unsigned char hash[32] = {};
    CSHA256().Write((const unsigned char*)name.data(), name.size()).Finalize(hash);
    m_addr.assign(ADDR_IPV6_SIZE, 0);
    memcpy(m_addr.data(), g_internal_prefix, sizeof(g_internal_prefix));
    memcpy(m_addr.data() + sizeof(g_internal_prefix), hash, ADDR_IPV6_SIZE - sizeof(g_internal_prefix));
    return true;
}

bool CNetAddr::SetSpecial(const std::string &strName)
{
    if (strName.size() <= 6 || strName.substr(strName.size() - 6, 6) != ".onion")
        return false;
    std::vector<unsigned char> vchAddr = DecodeBase32(strName.substr(0, strName.size() - 6).c_str());

    if (vchAddr.size() == ADDR_TORV2_SIZE) {
        // Tor v2: 10-byte address stored onioncat-mapped in the 16-byte form.
        m_addr.assign(ADDR_IPV6_SIZE, 0);
        memcpy(m_addr.data(), pchOnionCat, sizeof(pchOnionCat));
        memcpy(m_addr.data() + sizeof(pchOnionCat), vchAddr.data(), ADDR_TORV2_SIZE);
        return true;
    }

    if (vchAddr.size() == torv3::TOTAL_LEN) {
        // Tor v3: validate the version byte and SHA3-256 checksum, then store
        // the raw 32-byte pubkey.
        Span<const uint8_t> input_pubkey(vchAddr.data(), ADDR_TORV3_SIZE);
        Span<const uint8_t> input_checksum(vchAddr.data() + ADDR_TORV3_SIZE, torv3::CHECKSUM_LEN);
        const uint8_t input_version = vchAddr[ADDR_TORV3_SIZE + torv3::CHECKSUM_LEN];
        if (input_version != torv3::VERSION[0])
            return false;
        uint8_t calculated_checksum[torv3::CHECKSUM_LEN];
        torv3::Checksum(input_pubkey, calculated_checksum);
        if (memcmp(calculated_checksum, input_checksum.data(), torv3::CHECKSUM_LEN) != 0)
            return false;
        m_addr.assign(input_pubkey.begin(), input_pubkey.end());
        return true;
    }

    return false;
}

CNetAddr::CNetAddr(const struct in_addr& ipv4Addr)
{
    SetRaw(NET_IPV4, (const uint8_t*)&ipv4Addr);
}

CNetAddr::CNetAddr(const struct in6_addr& ipv6Addr, const uint32_t scope)
{
    SetRaw(NET_IPV6, (const uint8_t*)&ipv6Addr);
    scopeId = scope;
}

unsigned int CNetAddr::GetByte(int n) const
{
    return m_addr[15-n];
}

// The classifiers below inspect the fixed 16-byte IPv6-mapped layout. They are
// only meaningful for 16-byte addresses; for longer addresses (Tor v3 = 32
// bytes) they must report false so a v3 pubkey cannot accidentally match an
// IPv4/IPv6/RFC prefix. The `size() == ADDR_IPV6_SIZE` guards do not change
// behaviour for existing 16-byte addresses.
bool CNetAddr::IsIPv4() const
{
    return m_addr.size() == ADDR_IPV6_SIZE && (memcmp(m_addr.data(), pchIPv4, sizeof(pchIPv4)) == 0);
}

bool CNetAddr::IsIPv6() const
{
    return m_addr.size() == ADDR_IPV6_SIZE && (!IsIPv4() && !IsTor() && !IsInternal());
}

bool CNetAddr::IsRFC1918() const
{
    return IsIPv4() && (
        GetByte(3) == 10 ||
        (GetByte(3) == 192 && GetByte(2) == 168) ||
        (GetByte(3) == 172 && (GetByte(2) >= 16 && GetByte(2) <= 31)));
}

bool CNetAddr::IsRFC2544() const
{
    return IsIPv4() && GetByte(3) == 198 && (GetByte(2) == 18 || GetByte(2) == 19);
}

bool CNetAddr::IsRFC3927() const
{
    return IsIPv4() && (GetByte(3) == 169 && GetByte(2) == 254);
}

bool CNetAddr::IsRFC6598() const
{
    return IsIPv4() && GetByte(3) == 100 && GetByte(2) >= 64 && GetByte(2) <= 127;
}

bool CNetAddr::IsRFC5737() const
{
    return IsIPv4() && ((GetByte(3) == 192 && GetByte(2) == 0 && GetByte(1) == 2) ||
        (GetByte(3) == 198 && GetByte(2) == 51 && GetByte(1) == 100) ||
        (GetByte(3) == 203 && GetByte(2) == 0 && GetByte(1) == 113));
}

bool CNetAddr::IsRFC3849() const
{
    return m_addr.size() == ADDR_IPV6_SIZE && GetByte(15) == 0x20 && GetByte(14) == 0x01 && GetByte(13) == 0x0D && GetByte(12) == 0xB8;
}

bool CNetAddr::IsRFC3964() const
{
    return m_addr.size() == ADDR_IPV6_SIZE && (GetByte(15) == 0x20 && GetByte(14) == 0x02);
}

bool CNetAddr::IsRFC6052() const
{
    static const unsigned char pchRFC6052[] = {0,0x64,0xFF,0x9B,0,0,0,0,0,0,0,0};
    return m_addr.size() == ADDR_IPV6_SIZE && (memcmp(m_addr.data(), pchRFC6052, sizeof(pchRFC6052)) == 0);
}

bool CNetAddr::IsRFC4380() const
{
    return m_addr.size() == ADDR_IPV6_SIZE && (GetByte(15) == 0x20 && GetByte(14) == 0x01 && GetByte(13) == 0 && GetByte(12) == 0);
}

bool CNetAddr::IsRFC4862() const
{
    static const unsigned char pchRFC4862[] = {0xFE,0x80,0,0,0,0,0,0};
    return m_addr.size() == ADDR_IPV6_SIZE && (memcmp(m_addr.data(), pchRFC4862, sizeof(pchRFC4862)) == 0);
}

bool CNetAddr::IsRFC4193() const
{
    return m_addr.size() == ADDR_IPV6_SIZE && ((GetByte(15) & 0xFE) == 0xFC);
}

bool CNetAddr::IsRFC6145() const
{
    static const unsigned char pchRFC6145[] = {0,0,0,0,0,0,0,0,0xFF,0xFF,0,0};
    return m_addr.size() == ADDR_IPV6_SIZE && (memcmp(m_addr.data(), pchRFC6145, sizeof(pchRFC6145)) == 0);
}

bool CNetAddr::IsRFC4843() const
{
    return m_addr.size() == ADDR_IPV6_SIZE && (GetByte(15) == 0x20 && GetByte(14) == 0x01 && GetByte(13) == 0x00 && (GetByte(12) & 0xF0) == 0x10);
}

bool CNetAddr::IsTor() const
{
    // Tor v3: raw 32-byte ed25519 pubkey. Tor v2: onioncat-mapped in 16 bytes.
    if (m_addr.size() == ADDR_TORV3_SIZE)
        return true;
    return m_addr.size() == ADDR_IPV6_SIZE && (memcmp(m_addr.data(), pchOnionCat, sizeof(pchOnionCat)) == 0);
}

bool CNetAddr::IsLocal() const
{
   if (m_addr.size() != ADDR_IPV6_SIZE)
       return false;

    // IPv4 loopback
   if (IsIPv4() && (GetByte(3) == 127 || GetByte(3) == 0))
       return true;

   // IPv6 loopback (::1/128)
   static const unsigned char pchLocal[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
   if (memcmp(m_addr.data(), pchLocal, 16) == 0)
       return true;

   return false;
}

bool CNetAddr::IsValid() const
{
    // Tor v3 (raw 32-byte pubkey) is valid; sizes other than the legacy 16
    // bytes or a Tor v3 pubkey are not representable and are treated invalid.
    if (m_addr.size() == ADDR_TORV3_SIZE)
        return true;
    if (m_addr.size() != ADDR_IPV6_SIZE)
        return false;

    // Cleanup 3-byte shifted addresses caused by garbage in size field
    // of addr messages from versions before 0.2.9 checksum.
    // Two consecutive addr messages look like this:
    // header20 vectorlen3 addr26 addr26 addr26 header20 vectorlen3 addr26 addr26 addr26...
    // so if the first length field is garbled, it reads the second batch
    // of addr misaligned by 3 bytes.
    if (memcmp(m_addr.data(), pchIPv4+3, sizeof(pchIPv4)-3) == 0)
        return false;

    // unspecified IPv6 address (::/128)
    unsigned char ipNone6[16] = {};
    if (memcmp(m_addr.data(), ipNone6, 16) == 0)
        return false;

    // documentation IPv6 address
    if (IsRFC3849())
        return false;

    if (IsInternal())
        return false;

    if (IsIPv4())
    {
        // INADDR_NONE
        uint32_t ipNone = INADDR_NONE;
        if (memcmp(m_addr.data()+12, &ipNone, 4) == 0)
            return false;

        // 0
        ipNone = 0;
        if (memcmp(m_addr.data()+12, &ipNone, 4) == 0)
            return false;
    }

    return true;
}

bool CNetAddr::IsRoutable() const
{
    // Tor v3 addresses are routable; short-circuit before the 16-byte RFC
    // classifiers, which are not meaningful for a 32-byte pubkey.
    if (m_addr.size() == ADDR_TORV3_SIZE)
        return IsValid();
    return IsValid() && !(IsRFC1918() || IsRFC2544() || IsRFC3927() || IsRFC4862() || IsRFC6598() || IsRFC5737() || (IsRFC4193() && !IsTor()) || IsRFC4843() || IsLocal() || IsInternal());
}

bool CNetAddr::IsInternal() const
{
   return m_addr.size() == ADDR_IPV6_SIZE && memcmp(m_addr.data(), g_internal_prefix, sizeof(g_internal_prefix)) == 0;
}

enum Network CNetAddr::GetNetwork() const
{
    if (IsInternal())
        return NET_INTERNAL;

    if (!IsRoutable())
        return NET_UNROUTABLE;

    if (IsIPv4())
        return NET_IPV4;

    if (IsTor())
        return NET_ONION;

    return NET_IPV6;
}

std::string CNetAddr::ToStringIP() const
{
    // Tor v3: base32(pubkey || checksum || version) + ".onion".
    if (m_addr.size() == ADDR_TORV3_SIZE) {
        uint8_t checksum[torv3::CHECKSUM_LEN];
        torv3::Checksum(Span<const uint8_t>(m_addr.data(), ADDR_TORV3_SIZE), checksum);
        std::vector<uint8_t> address;
        address.reserve(torv3::TOTAL_LEN);
        address.insert(address.end(), m_addr.begin(), m_addr.end());
        address.insert(address.end(), checksum, checksum + torv3::CHECKSUM_LEN);
        address.push_back(torv3::VERSION[0]);
        return EncodeBase32(address.data(), address.size()) + ".onion";
    }
    if (IsTor())
        return EncodeBase32(&m_addr[6], 10) + ".onion";
    if (IsInternal())
        return EncodeBase32(m_addr.data() + sizeof(g_internal_prefix), ADDR_IPV6_SIZE - sizeof(g_internal_prefix)) + ".internal";
    CService serv(*this, 0);
    struct sockaddr_storage sockaddr;
    socklen_t socklen = sizeof(sockaddr);
    if (serv.GetSockAddr((struct sockaddr*)&sockaddr, &socklen)) {
        char name[1025] = "";
        if (!getnameinfo((const struct sockaddr*)&sockaddr, socklen, name, sizeof(name), nullptr, 0, NI_NUMERICHOST))
            return std::string(name);
    }
    if (IsIPv4())
        return strprintf("%u.%u.%u.%u", GetByte(3), GetByte(2), GetByte(1), GetByte(0));
    else
        return strprintf("%x:%x:%x:%x:%x:%x:%x:%x",
                         GetByte(15) << 8 | GetByte(14), GetByte(13) << 8 | GetByte(12),
                         GetByte(11) << 8 | GetByte(10), GetByte(9) << 8 | GetByte(8),
                         GetByte(7) << 8 | GetByte(6), GetByte(5) << 8 | GetByte(4),
                         GetByte(3) << 8 | GetByte(2), GetByte(1) << 8 | GetByte(0));
}

std::string CNetAddr::ToString() const
{
    return ToStringIP();
}

bool operator==(const CNetAddr& a, const CNetAddr& b)
{
    // Length-aware: for the 16-byte types this is identical to the previous
    // memcmp over 16 bytes; it additionally distinguishes 32-byte Tor v3.
    return a.m_addr == b.m_addr;
}

bool operator<(const CNetAddr& a, const CNetAddr& b)
{
    // Lexicographic over the raw bytes. For equal-length 16-byte addresses this
    // matches the previous `memcmp(.., 16) < 0` ordering exactly, so addrman
    // bucketing/serialization order is unchanged.
    return std::lexicographical_compare(a.m_addr.begin(), a.m_addr.end(),
                                        b.m_addr.begin(), b.m_addr.end());
}

bool CNetAddr::GetInAddr(struct in_addr* pipv4Addr) const
{
    if (!IsIPv4())
        return false;
    memcpy(pipv4Addr, m_addr.data()+12, 4);
    return true;
}

bool CNetAddr::GetIn6Addr(struct in6_addr* pipv6Addr) const
{
    if (!IsIPv6()) {
        return false;
    }
    memcpy(pipv6Addr, m_addr.data(), 16);
    return true;
}

// get canonical identifier of an address' group
// no two connections will be attempted to addresses with the same group
std::vector<unsigned char> CNetAddr::GetGroup() const
{
    std::vector<unsigned char> vchRet;

    // Tor v3: like Tor v2 below (and upstream Bitcoin Core), all onion
    // addresses share a small fixed set of 16 groups keyed by the first 4 bits
    // of the address. Onion keys are free to generate, so giving each address
    // its own group would let a single attacker spread across arbitrarily many
    // addrman buckets. Handled before the 16-byte logic since GetByte()/the
    // RFC checks assume the legacy layout.
    if (m_addr.size() == ADDR_TORV3_SIZE) {
        vchRet.push_back(NET_ONION);
        vchRet.push_back(m_addr[0] | ((1 << 4) - 1));
        return vchRet;
    }

    int nClass = NET_IPV6;
    int nStartByte = 0;
    int nBits = 16;

    // all local addresses belong to the same group
    if (IsLocal())
    {
        nClass = 255;
        nBits = 0;
    }
    // all internal-usage addresses get their own group
    if (IsInternal())
    {
        nClass = NET_INTERNAL;
        nStartByte = sizeof(g_internal_prefix);
        nBits = (ADDR_IPV6_SIZE - sizeof(g_internal_prefix)) * 8;
    }
    // all other unroutable addresses belong to the same group
    else if (!IsRoutable())
    {
        nClass = NET_UNROUTABLE;
        nBits = 0;
    }
    // for IPv4 addresses, '1' + the 16 higher-order bits of the IP
    // includes mapped IPv4, SIIT translated IPv4, and the well-known prefix
    else if (IsIPv4() || IsRFC6145() || IsRFC6052())
    {
        nClass = NET_IPV4;
        nStartByte = 12;
    }
    // for 6to4 tunnelled addresses, use the encapsulated IPv4 address
    else if (IsRFC3964())
    {
        nClass = NET_IPV4;
        nStartByte = 2;
    }
    // for Teredo-tunnelled IPv6 addresses, use the encapsulated IPv4 address
    else if (IsRFC4380())
    {
        vchRet.push_back(NET_IPV4);
        vchRet.push_back(GetByte(3) ^ 0xFF);
        vchRet.push_back(GetByte(2) ^ 0xFF);
        return vchRet;
    }
    else if (IsTor())
    {
        nClass = NET_ONION;
        nStartByte = 6;
        nBits = 4;
    }
    // for he.net, use /36 groups
    else if (GetByte(15) == 0x20 && GetByte(14) == 0x01 && GetByte(13) == 0x04 && GetByte(12) == 0x70)
        nBits = 36;
    // for the rest of the IPv6 network, use /32 groups
    else
        nBits = 32;

    vchRet.push_back(nClass);
    while (nBits >= 8)
    {
        vchRet.push_back(GetByte(15 - nStartByte));
        nStartByte++;
        nBits -= 8;
    }
    if (nBits > 0)
        vchRet.push_back(GetByte(15 - nStartByte) | ((1 << (8 - nBits)) - 1));

    return vchRet;
}

// --- BIP155 (addrv2) codec ---------------------------------------------------
// Maps the internal (16-byte-mapped or 32-byte Tor v3) representation to/from
// the BIP155 wire form: a network id plus the raw per-network address bytes.

uint8_t CNetAddr::GetBIP155Network() const
{
    if (IsIPv4())
        return BIP155_NET_IPV4;
    if (m_addr.size() == ADDR_TORV3_SIZE)
        return BIP155_NET_TORV3;
    if (IsTor())                     // 16-byte onioncat reaches here
        return BIP155_NET_TORV2;
    if (IsInternal())                // internal addresses are not relayed
        return 0;
    if (m_addr.size() == ADDR_IPV6_SIZE)
        return BIP155_NET_IPV6;
    return 0;
}

std::vector<uint8_t> CNetAddr::GetAddrV2Bytes() const
{
    switch (GetBIP155Network()) {
    case BIP155_NET_IPV4:  return std::vector<uint8_t>(m_addr.begin() + 12, m_addr.begin() + 16);
    case BIP155_NET_IPV6:  return std::vector<uint8_t>(m_addr.begin(), m_addr.begin() + 16);
    case BIP155_NET_TORV2: return std::vector<uint8_t>(m_addr.begin() + sizeof(pchOnionCat), m_addr.begin() + 16);
    case BIP155_NET_TORV3: return std::vector<uint8_t>(m_addr.begin(), m_addr.begin() + ADDR_TORV3_SIZE);
    default:               return {};
    }
}

bool CNetAddr::SetFromBIP155(uint8_t bip155_net, const std::vector<uint8_t>& bytes)
{
    size_t expected_size = 0;
    switch (bip155_net) {
    case BIP155_NET_IPV4:  expected_size = ADDR_IPV4_SIZE;  break;
    case BIP155_NET_IPV6:  expected_size = ADDR_IPV6_SIZE;  break;
    case BIP155_NET_TORV2: expected_size = ADDR_TORV2_SIZE; break;
    case BIP155_NET_TORV3: expected_size = ADDR_TORV3_SIZE; break;
    default:
        // Unknown network id (this includes I2P/CJDNS, which are not supported
        // here): the payload has already been consumed by the caller, so just
        // mark the address invalid (16 zero bytes -> IsValid() false) so it is
        // never relayed or connected to.
        m_addr.assign(ADDR_IPV6_SIZE, 0);
        return false;
    }
    if (bytes.size() != expected_size) {
        // BIP155: a known network id with the wrong address length makes the
        // whole message invalid (as in upstream Bitcoin Core).
        throw std::ios_base::failure(strprintf("BIP155 network %u address with length %u (should be %u)",
                                               bip155_net, bytes.size(), expected_size));
    }

    switch (bip155_net) {
    case BIP155_NET_IPV4:
        m_addr.assign(ADDR_IPV6_SIZE, 0);
        memcpy(m_addr.data(), pchIPv4, 12);
        memcpy(m_addr.data() + 12, bytes.data(), ADDR_IPV4_SIZE);
        return true;
    case BIP155_NET_IPV6:
        m_addr.assign(bytes.begin(), bytes.end());
        // IPv4 and Tor v2 have their own BIP155 network ids and must not be
        // embedded in IPv6 the way the legacy encoding does; treat such an
        // address as invalid, as upstream does. The internal prefix is the
        // exception: we write internal placeholders that way ourselves.
        if (memcmp(m_addr.data(), pchIPv4, sizeof(pchIPv4)) == 0 ||
            memcmp(m_addr.data(), pchOnionCat, sizeof(pchOnionCat)) == 0) {
            m_addr.assign(ADDR_IPV6_SIZE, 0);
            return false;
        }
        return true;
    case BIP155_NET_TORV2:
        m_addr.assign(ADDR_IPV6_SIZE, 0);
        memcpy(m_addr.data(), pchOnionCat, sizeof(pchOnionCat));
        memcpy(m_addr.data() + sizeof(pchOnionCat), bytes.data(), ADDR_TORV2_SIZE);
        return true;
    default: // BIP155_NET_TORV3
        m_addr.assign(bytes.begin(), bytes.end());
        return true;
    }
}

uint64_t CNetAddr::GetHash() const
{
    uint256 hash = Hash(m_addr.data(), m_addr.data() + m_addr.size());
    uint64_t nRet;
    memcpy(&nRet, &hash, sizeof(nRet));
    return nRet;
}

// private extensions to enum Network, only returned by GetExtNetwork,
// and only used in GetReachabilityFrom
static const int NET_UNKNOWN = NET_MAX + 0;
static const int NET_TEREDO  = NET_MAX + 1;
int static GetExtNetwork(const CNetAddr *addr)
{
    if (addr == nullptr)
        return NET_UNKNOWN;
    if (addr->IsRFC4380())
        return NET_TEREDO;
    return addr->GetNetwork();
}

/** Calculates a metric for how reachable (*this) is from a given partner */
int CNetAddr::GetReachabilityFrom(const CNetAddr *paddrPartner) const
{
    enum Reachability {
        REACH_UNREACHABLE,
        REACH_DEFAULT,
        REACH_TEREDO,
        REACH_IPV6_WEAK,
        REACH_IPV4,
        REACH_IPV6_STRONG,
        REACH_PRIVATE
    };

    if (!IsRoutable() || IsInternal())
        return REACH_UNREACHABLE;

    int ourNet = GetExtNetwork(this);
    int theirNet = GetExtNetwork(paddrPartner);
    bool fTunnel = IsRFC3964() || IsRFC6052() || IsRFC6145();

    switch(theirNet) {
    case NET_IPV4:
        switch(ourNet) {
        default:       return REACH_DEFAULT;
        case NET_IPV4: return REACH_IPV4;
        }
    case NET_IPV6:
        switch(ourNet) {
        default:         return REACH_DEFAULT;
        case NET_TEREDO: return REACH_TEREDO;
        case NET_IPV4:   return REACH_IPV4;
        case NET_IPV6:   return fTunnel ? REACH_IPV6_WEAK : REACH_IPV6_STRONG; // only prefer giving our IPv6 address if it's not tunnelled
        }
    case NET_ONION:
        switch(ourNet) {
        default:         return REACH_DEFAULT;
        case NET_IPV4:   return REACH_IPV4; // Tor users can connect to IPv4 as well
        case NET_ONION:    return REACH_PRIVATE;
        }
    case NET_TEREDO:
        switch(ourNet) {
        default:          return REACH_DEFAULT;
        case NET_TEREDO:  return REACH_TEREDO;
        case NET_IPV6:    return REACH_IPV6_WEAK;
        case NET_IPV4:    return REACH_IPV4;
        }
    case NET_UNKNOWN:
    case NET_UNROUTABLE:
    default:
        switch(ourNet) {
        default:          return REACH_DEFAULT;
        case NET_TEREDO:  return REACH_TEREDO;
        case NET_IPV6:    return REACH_IPV6_WEAK;
        case NET_IPV4:    return REACH_IPV4;
        case NET_ONION:     return REACH_PRIVATE; // either from Tor, or don't care about our address
        }
    }
}

CService::CService() : port(0)
{
}

CService::CService(const CNetAddr& cip, uint16_t portIn) : CNetAddr(cip), port(portIn)
{
}

CService::CService(const struct in_addr& ipv4Addr, uint16_t portIn) : CNetAddr(ipv4Addr), port(portIn)
{
}

CService::CService(const struct in6_addr& ipv6Addr, uint16_t portIn) : CNetAddr(ipv6Addr), port(portIn)
{
}

CService::CService(const struct sockaddr_in& addr) : CNetAddr(addr.sin_addr), port(ntohs(addr.sin_port))
{
    assert(addr.sin_family == AF_INET);
}

CService::CService(const struct sockaddr_in6 &addr) : CNetAddr(addr.sin6_addr, addr.sin6_scope_id), port(ntohs(addr.sin6_port))
{
   assert(addr.sin6_family == AF_INET6);
}

bool CService::SetSockAddr(const struct sockaddr *paddr)
{
    switch (paddr->sa_family) {
    case AF_INET:
        *this = CService(*(const struct sockaddr_in*)paddr);
        return true;
    case AF_INET6:
        *this = CService(*(const struct sockaddr_in6*)paddr);
        return true;
    default:
        return false;
    }
}

uint16_t CService::GetPort() const
{
    return port;
}

bool operator==(const CService& a, const CService& b)
{
    return static_cast<CNetAddr>(a) == static_cast<CNetAddr>(b) && a.port == b.port;
}

bool operator<(const CService& a, const CService& b)
{
    return static_cast<CNetAddr>(a) < static_cast<CNetAddr>(b) || (static_cast<CNetAddr>(a) == static_cast<CNetAddr>(b) && a.port < b.port);
}

bool CService::GetSockAddr(struct sockaddr* paddr, socklen_t *addrlen) const
{
    if (IsIPv4()) {
        if (*addrlen < (socklen_t)sizeof(struct sockaddr_in))
            return false;
        *addrlen = sizeof(struct sockaddr_in);
        struct sockaddr_in *paddrin = (struct sockaddr_in*)paddr;
        memset(paddrin, 0, *addrlen);
        if (!GetInAddr(&paddrin->sin_addr))
            return false;
        paddrin->sin_family = AF_INET;
        paddrin->sin_port = htons(port);
        return true;
    }
    if (IsIPv6()) {
        if (*addrlen < (socklen_t)sizeof(struct sockaddr_in6))
            return false;
        *addrlen = sizeof(struct sockaddr_in6);
        struct sockaddr_in6 *paddrin6 = (struct sockaddr_in6*)paddr;
        memset(paddrin6, 0, *addrlen);
        if (!GetIn6Addr(&paddrin6->sin6_addr))
            return false;
        paddrin6->sin6_scope_id = scopeId;
        paddrin6->sin6_family = AF_INET6;
        paddrin6->sin6_port = htons(port);
        return true;
    }
    return false;
}

std::vector<unsigned char> CService::GetKey() const
{
     // Length-aware key: raw address bytes followed by the port. For 16-byte
     // addresses this is byte-identical to the previous fixed 18-byte key; Tor
     // v3 (32 bytes) yields a distinct 34-byte key rather than colliding on the
     // first 16 bytes.
     std::vector<unsigned char> vKey;
     vKey.resize(m_addr.size() + 2);
     memcpy(vKey.data(), m_addr.data(), m_addr.size());
     vKey[m_addr.size()] = port / 0x100;
     vKey[m_addr.size() + 1] = port & 0x0FF;
     return vKey;
}

std::string CService::ToStringPort() const
{
    return strprintf("%u", port);
}

std::string CService::ToStringIPPort() const
{
    if (IsIPv4() || IsTor() || IsInternal()) {
        return ToStringIP() + ":" + ToStringPort();
    } else {
        return "[" + ToStringIP() + "]:" + ToStringPort();
    }
}

std::string CService::ToString() const
{
    return ToStringIPPort();
}

CSubNet::CSubNet():
    valid(false)
{
    memset(netmask, 0, sizeof(netmask));
}

CSubNet::CSubNet(const CNetAddr &addr, int32_t mask)
{
    // Masked subnets are only representable for 16-byte (IPv4/IPv6-mapped)
    // addresses; a Tor v3 address can only form a single-address subnet via
    // the CSubNet(addr) constructor.
    valid = addr.IsAddrV1Compatible();
    network = addr;
    // Default to /32 (IPv4) or /128 (IPv6), i.e. match single address
    memset(netmask, 255, sizeof(netmask));

    // IPv4 addresses start at offset 12, and first 12 bytes must match, so just offset n
    const int astartofs = network.IsIPv4() ? 12 : 0;

    int32_t n = mask;
    if(n >= 0 && n <= (128 - astartofs*8)) // Only valid if in range of bits of address
    {
        n += astartofs*8;
        // Clear bits [n..127]
        for (; n < 128; ++n)
            netmask[n>>3] &= ~(1<<(7-(n&7)));
    } else
        valid = false;

    // Normalize network according to netmask
    for(int x=0; x<16; ++x)
        network.m_addr[x] &= netmask[x];
}

CSubNet::CSubNet(const CNetAddr &addr, const CNetAddr &mask)
{
    // See the int32_t-mask constructor: netmasks require the 16-byte layout.
    valid = addr.IsAddrV1Compatible();
    network = addr;
    // Default to /32 (IPv4) or /128 (IPv6), i.e. match single address
    memset(netmask, 255, sizeof(netmask));

    // IPv4 addresses start at offset 12, and first 12 bytes must match, so just offset n
    const int astartofs = network.IsIPv4() ? 12 : 0;

    for(int x=astartofs; x<16; ++x)
        netmask[x] = mask.m_addr[x];

    // Normalize network according to netmask
    for(int x=0; x<16; ++x)
        network.m_addr[x] &= netmask[x];
}

CSubNet::CSubNet(const CNetAddr &addr):
    valid(addr.IsValid())
{
    memset(netmask, 255, sizeof(netmask));
    network = addr;
}

bool CSubNet::Match(const CNetAddr &addr) const
{
    if (!valid || !addr.IsValid())
        return false;
    // A netmask is only meaningful over addresses of the same size. Without
    // this guard a 32-byte Tor v3 address would have its first 16 pubkey
    // bytes compared against an IPv4/IPv6 mask (e.g. ::/0 would match every
    // v3 address).
    if (network.m_addr.size() != addr.m_addr.size())
        return false;
    if (network.m_addr.size() != ADDR_IPV6_SIZE) {
        // Non-IP addresses (Tor v3) only form single-address subnets, so a
        // match means exact equality.
        return std::equal(network.m_addr.begin(), network.m_addr.end(), addr.m_addr.begin());
    }
    for(int x=0; x<16; ++x)
        if ((addr.m_addr[x] & netmask[x]) != network.m_addr[x])
            return false;
    return true;
}

static inline int NetmaskBits(uint8_t x)
{
    switch(x) {
    case 0x00: return 0;
    case 0x80: return 1;
    case 0xc0: return 2;
    case 0xe0: return 3;
    case 0xf0: return 4;
    case 0xf8: return 5;
    case 0xfc: return 6;
    case 0xfe: return 7;
    case 0xff: return 8;
    default: return -1;
    }
}

std::string CSubNet::ToString() const
{
    /* Parse binary 1{n}0{N-n} to see if mask can be represented as /n */
    int cidr = 0;
    bool valid_cidr = true;
    int n = network.IsIPv4() ? 12 : 0;
    for (; n < 16 && netmask[n] == 0xff; ++n)
        cidr += 8;
    if (n < 16) {
        int bits = NetmaskBits(netmask[n]);
        if (bits < 0)
            valid_cidr = false;
        else
            cidr += bits;
        ++n;
    }
    for (; n < 16 && valid_cidr; ++n)
        if (netmask[n] != 0x00)
            valid_cidr = false;

    /* Format output */
    std::string strNetmask;
    if (valid_cidr) {
        strNetmask = strprintf("%u", cidr);
    } else {
        if (network.IsIPv4())
            strNetmask = strprintf("%u.%u.%u.%u", netmask[12], netmask[13], netmask[14], netmask[15]);
        else
            strNetmask = strprintf("%x:%x:%x:%x:%x:%x:%x:%x",
                             netmask[0] << 8 | netmask[1], netmask[2] << 8 | netmask[3],
                             netmask[4] << 8 | netmask[5], netmask[6] << 8 | netmask[7],
                             netmask[8] << 8 | netmask[9], netmask[10] << 8 | netmask[11],
                             netmask[12] << 8 | netmask[13], netmask[14] << 8 | netmask[15]);
    }

    return network.ToString() + "/" + strNetmask;
}

bool CSubNet::IsValid() const
{
    return valid;
}

bool operator==(const CSubNet& a, const CSubNet& b)
{
    return a.valid == b.valid && a.network == b.network && !memcmp(a.netmask, b.netmask, 16);
}

bool operator<(const CSubNet& a, const CSubNet& b)
{
    return (a.network < b.network || (a.network == b.network && memcmp(a.netmask, b.netmask, 16) < 0));
}
