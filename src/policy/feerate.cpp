// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <policy/feerate.h>

#include <tinyformat.h>

#include <cmath>
#include <limits>

// a * b / c, rounded toward zero like integer division, for c > 0. When a * b
// doesn't fit in 64 bits (possible for Veil: MAX_MONEY * 1000 is about 3e19), work
// it out in floating point and clamp it to the CAmount range. That only happens
// for fees or sizes far beyond anything real; it used to be signed overflow
// (undefined behaviour).
static CAmount MulDivTowardZero(CAmount a, int64_t b, int64_t c)
{
    CAmount nProduct;
    if (!__builtin_mul_overflow(a, b, &nProduct))
        return nProduct / c;
    const long double dResult = std::trunc((long double)a * (long double)b / (long double)c);
    if (dResult >= (long double)std::numeric_limits<CAmount>::max())
        return std::numeric_limits<CAmount>::max();
    if (dResult <= (long double)std::numeric_limits<CAmount>::min())
        return std::numeric_limits<CAmount>::min();
    return (CAmount)dResult;
}

const std::string CURRENCY_UNIT = "VEIL";

CFeeRate::CFeeRate(const CAmount& nFeePaid, size_t nBytes_)
{
    assert(nBytes_ <= uint64_t(std::numeric_limits<int64_t>::max()));
    int64_t nSize = int64_t(nBytes_);

    if (nSize > 0)
        nSatoshisPerK = MulDivTowardZero(nFeePaid, 1000, nSize);
    else
        nSatoshisPerK = 0;
}

CAmount CFeeRate::GetFee(size_t nBytes_) const
{
    assert(nBytes_ <= uint64_t(std::numeric_limits<int64_t>::max()));
    int64_t nSize = int64_t(nBytes_);

    CAmount nFee = MulDivTowardZero(nSatoshisPerK, nSize, 1000);

    if (nFee == 0 && nSize != 0) {
        if (nSatoshisPerK > 0)
            nFee = CAmount(1);
        if (nSatoshisPerK < 0)
            nFee = CAmount(-1);
    }

    return nFee;
}

std::string CFeeRate::ToString() const
{
    return strprintf("%d.%08d %s/kB", nSatoshisPerK / COIN, nSatoshisPerK % COIN, CURRENCY_UNIT);
}
