// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include <config/veil-config.h>
#endif

#include <util/time.h>

#include <atomic>
#include <boost/date_time/posix_time/posix_time.hpp>
#include <ctime>
#include <thread>

#include <tinyformat.h>

void UninterruptibleSleep(const std::chrono::microseconds& n) { std::this_thread::sleep_for(n); }

static std::atomic<int64_t> nMockTime(0); //!< For unit testing

int64_t GetTime()
{
    int64_t mocktime = nMockTime.load(std::memory_order_relaxed);
    if (mocktime) return mocktime;

    time_t now = time(nullptr);
    assert(now > 0);
    return now;
}

template <typename T>
T GetTime()
{
    const std::chrono::seconds mocktime{nMockTime.load(std::memory_order_relaxed)};

    return std::chrono::duration_cast<T>(
        mocktime.count() ?
            mocktime :
            std::chrono::microseconds{GetTimeMicros()});
}
template std::chrono::seconds GetTime();
template std::chrono::milliseconds GetTime();
template std::chrono::microseconds GetTime();

void SetMockTime(int64_t nMockTimeIn)
{
    nMockTime.store(nMockTimeIn, std::memory_order_relaxed);
}

int64_t GetMockTime()
{
    return nMockTime.load(std::memory_order_relaxed);
}

int64_t GetTimeMillis()
{
    int64_t now = (boost::posix_time::microsec_clock::universal_time() -
                   boost::posix_time::ptime(boost::gregorian::date(1970,1,1))).total_milliseconds();
    assert(now > 0);
    return now;
}

int64_t GetTimeMicros()
{
    int64_t now = (boost::posix_time::microsec_clock::universal_time() -
                   boost::posix_time::ptime(boost::gregorian::date(1970,1,1))).total_microseconds();
    assert(now > 0);
    return now;
}

int64_t GetSystemTimeInSeconds()
{
    return GetTimeMicros()/1000000;
}

std::string FormatISO8601DateTime(int64_t nTime) {
    struct tm ts;
    time_t time_val = nTime;
#if defined(_MSC_VER) || defined(_WIN32)
    gmtime_s(&ts, &time_val);
#else
    gmtime_r(&time_val, &ts);
#endif
    return strprintf("%04i-%02i-%02iT%02i:%02i:%02iZ", ts.tm_year + 1900, ts.tm_mon + 1, ts.tm_mday, ts.tm_hour, ts.tm_min, ts.tm_sec);
}

std::string FormatISO8601Date(int64_t nTime) {
    struct tm ts;
    time_t time_val = nTime;
#if defined(_MSC_VER) || defined(_WIN32)
    gmtime_s(&ts, &time_val);
#else
    gmtime_r(&time_val, &ts);
#endif
    return strprintf("%04i-%02i-%02i", ts.tm_year + 1900, ts.tm_mon + 1, ts.tm_mday);
}

std::string FormatISO8601Time(int64_t nTime) {
    struct tm ts;
    time_t time_val = nTime;
#if defined(_MSC_VER) || defined(_WIN32)
    gmtime_s(&ts, &time_val);
#else
    gmtime_r(&time_val, &ts);
#endif
    return strprintf("%02i:%02i:%02iZ", ts.tm_hour, ts.tm_min, ts.tm_sec);
}

uint64_t ISO8601Date_Now()
{
     time_t rawtime;
     time ( &rawtime );

     return (uint64_t) rawtime;
}

// Parses "YYYY-MM-DD", optionally followed by ":HH:MM". Returns false if the
// date part is missing.
static bool ISO8601Date_Parse(const std::string& dateString, int& year, int& month, int& day, int& hour, int& minute)
{
    year = month = day = hour = minute = 0;
    const int n = sscanf(dateString.c_str(), "%d-%d-%d:%d:%d", &year, &month, &day, &hour, &minute);
    if (n < 3)
        return false;
    if (n < 5) {
        hour = 0;
        minute = 0;
    }
    return true;
}

static bool IsLeapYear(int year)
{
    return year % 400 == 0 || (year % 4 == 0 && year % 100 != 0);
}

static int DaysInMonth(int year, int month)
{
    static const int days[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    return (month == 2 && IsLeapYear(year)) ? 29 : days[month - 1];
}

// Days from 1970-01-01 to the given date (proleptic Gregorian calendar).
static int64_t DaysFromCivil(int64_t y, int m, int d)
{
    y -= m <= 2;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const int64_t yoe = y - era * 400;
    const int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

// The date is read as UTC, like the dates written to exports
// (FormatISO8601DateTime) and the transaction times they're compared with. It
// used to be read in the local time zone, with mktime.
uint64_t ISO8601Date_FromString(const std::string& dateString)
{
    int year, month, day, hour, minute;
    if (!ISO8601Date_Parse(dateString, year, month, day, hour, minute))
        return 0;
    const int64_t nTime = DaysFromCivil(year, month, day) * 86400 + hour * 3600 + minute * 60;
    return nTime < 0 ? 0 : (uint64_t)nTime;
}

bool ISO8601Date_Validate(const std::string& dateString)
{
    int year, month, day, hour, minute;
    if (!ISO8601Date_Parse(dateString, year, month, day, hour, minute))
        return false;
    if (year < 1900 || year > 9999)
        return false;
    if (month < 1 || month > 12)
        return false;
    // The old check had the 30- and 31-day months mixed up after July (it
    // rejected 2020-12-31 and accepted 2020-09-31) and rejected every day of a
    // leap-year February but the 29th.
    if (day < 1 || day > DaysInMonth(year, month))
        return false;
    if (hour < 0 || hour > 23)
        return false;
    if (minute < 0 || minute > 59)
        return false;

    return true;
}

