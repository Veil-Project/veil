// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <rpc/client.h>
#include <rpc/protocol.h>
#include <util/system.h>

#include <set>
#include <stdint.h>

class CRPCConvertParam
{
public:
    std::string methodName; //!< method whose params want conversion
    int paramIdx;           //!< 0-based idx of param to convert
    std::string paramName;  //!< parameter name
};

/**
 * Specify a (method, idx, name) here if the argument is a non-string RPC
 * argument and needs to be converted from JSON.
 *
 * @note Parameter indexes start from 0.
 */
static const CRPCConvertParam vRPCConvertParams[] =
{
    { "setmocktime", 0, "timestamp" },
    { "generate", 0, "nblocks" },
    { "generate", 1, "maxtries" },
    { "generatecontinuous", 0, "fGenerate"},
    { "generatecontinuous", 1, "threads"},
    { "generatecontinuous", 2, "override"},
    { "generatetoaddress", 0, "nblocks" },
    { "generatetoaddress", 2, "maxtries" },
    { "getnetworkhashps", 0, "nblocks" },
    { "getnetworkhashps", 1, "height" },
    { "sendtoaddress", 1, "amount" },
    { "sendtoaddress", 4, "subtractfeefromamount" },
    { "sendtoaddress", 5 , "replaceable" },
    { "sendtoaddress", 6 , "conf_target" },
    { "sendtoaddress", 8 , "useDandelion" },
    { "sendbasecointostealth", 1, "amount" },
    { "sendbasecointostealth", 4, "subtractfeefromamount" },
    { "sendstealthtobasecoin", 1, "amount" },
    { "sendstealthtobasecoin", 4, "subtractfeefromamount" },
    { "sendstealthtobasecoin", 6, "inputs_per_tx" },
    { "sendstealthtostealth", 1, "amount" },
    { "sendstealthtostealth", 4, "subtractfeefromamount" },
    { "sendstealthtostealth", 6, "inputs_per_tx" },
    { "sendstealthtoringct", 1, "amount" },
    { "sendstealthtoringct", 4, "subtractfeefromamount" },
    { "sendstealthtoringct", 6, "inputs_per_tx" },
    { "sendringcttobasecoin", 1, "amount" },
    { "sendringcttobasecoin", 4, "subtractfeefromamount" },
    { "sendringcttobasecoin", 6, "ringsize" },
    { "sendringcttobasecoin", 7, "inputs_per_sig" },
    { "sendringcttobasecoin", 8, "inputs_per_tx" },
    { "sendringcttostealth", 1, "amount" },
    { "sendringcttostealth", 4, "subtractfeefromamount" },
    { "sendringcttostealth", 6, "ringsize" },
    { "sendringcttostealth", 7, "inputs_per_sig" },
    { "sendringcttostealth", 8, "inputs_per_tx" },
    { "sendringcttoringct", 1, "amount" },
    { "sendringcttoringct", 4, "subtractfeefromamount" },
    { "sendringcttoringct", 6, "ringsize" },
    { "sendringcttoringct", 7, "inputs_per_sig" },
    { "sendringcttoringct", 8, "inputs_per_tx" },
    { "sendtypeto", 2, "outputs" },
    { "sendtypeto", 5, "ringsize" },
    { "sendtypeto", 6, "inputs_per_sig" },
    { "sendtypeto", 7, "test_fee" },
    { "sendtypeto", 8, "coin_control" },
    { "sendtypeto", 9, "inputs_per_tx" },
    { "createrawbasecointransaction", 0, "inputs" },
    { "createrawbasecointransaction", 1, "outputs" },
    { "createrawbasecointransaction", 2, "locktime" },
    { "createrawbasecointransaction", 3, "replaceable" },
    { "fundrawtransactionfrom", 2, "input_amounts" },
    { "fundrawtransactionfrom", 3, "output_amounts" },
    { "fundrawtransactionfrom", 4, "options" },
    { "verifyrawtransaction", 1, "prevtxs" },
    { "verifyrawtransaction", 2, "returndecoded" },
    { "setnonautomintaddress", 1, "foverride"},
    { "settxfee", 0, "amount" },
    { "sethdseed", 0, "newkeypool" },
    { "getreceivedbyaddress", 1, "minconf" },
    { "getreceivedbyaccount", 1, "minconf" },
    { "getreceivedbylabel", 1, "minconf" },
    { "listreceivedbyaddress", 0, "minconf" },
    { "listreceivedbyaddress", 1, "include_empty" },
    { "listreceivedbyaddress", 2, "include_watchonly" },
    { "listreceivedbyaddress", 3, "address_filter" },
    { "listreceivedbyaccount", 0, "minconf" },
    { "listreceivedbyaccount", 1, "include_empty" },
    { "listreceivedbyaccount", 2, "include_watchonly" },
    { "listreceivedbylabel", 0, "minconf" },
    { "listreceivedbylabel", 1, "include_empty" },
    { "listreceivedbylabel", 2, "include_watchonly" },
    { "getbalance", 1, "minconf" },
    { "getbalance", 2, "include_watchonly" },
    { "getblockhash", 0, "height" },
    { "getchainalgostats", 0, "blocks" },
    { "getchainalgostats", 1, "height" },
    { "getzerocoinsupply", 0, "height" },
    { "waitforblockheight", 0, "height" },
    { "waitforblockheight", 1, "timeout" },
    { "waitforblock", 1, "timeout" },
    { "waitfornewblock", 0, "timeout" },
    { "move", 2, "amount" },
    { "move", 3, "minconf" },
    { "sendfrom", 2, "amount" },
    { "sendfrom", 3, "minconf" },
    { "listtransactions", 1, "count" },
    { "listtransactions", 2, "skip" },
    { "listtransactions", 3, "include_watchonly" },
    { "setautoconvert", 0, "enable" },
    { "walletpassphrase", 1, "unlockforstakingonly" },
    { "walletpassphrase", 2, "timeout" },
    { "getblocktemplate", 0, "template_request" },
    { "exporttransactions", 5, "include_watchonly" },
    { "listsinceblock", 1, "target_confirmations" },
    { "listsinceblock", 2, "include_watchonly" },
    { "listsinceblock", 3, "include_removed" },
    { "sendmany", 1, "amounts" },
    { "sendmany", 2, "minconf" },
    { "sendmany", 4, "subtractfeefrom" },
    { "sendmany", 5 , "replaceable" },
    { "sendmany", 6 , "conf_target" },
    { "scantxoutset", 1, "scanobjects" },
    { "addmultisigaddress", 0, "nrequired" },
    { "addmultisigaddress", 1, "keys" },
    { "createmultisig", 0, "nrequired" },
    { "createmultisig", 1, "keys" },
    { "listunspent", 0, "minconf" },
    { "listunspent", 1, "maxconf" },
    { "listunspent", 2, "addresses" },
    { "listunspent", 3, "include_unsafe" },
    { "listunspent", 4, "query_options" },
    { "getblock", 1, "verbosity" },
    { "getblock", 1, "verbose" },
    { "getblockheader", 1, "verbose" },
    { "getchaintxstats", 0, "nblocks" },
    { "gettransaction", 1, "include_watchonly" },
    { "getrawtransaction", 1, "verbose" },
    { "createrawtransaction", 0, "inputs" },
    { "createrawtransaction", 1, "outputs" },
    { "createrawtransaction", 2, "locktime" },
    { "createrawtransaction", 3, "replaceable" },
    { "decoderawtransaction", 1, "iswitness" },
    { "signrawtransaction", 1, "prevtxs" },
    { "signrawtransaction", 2, "privkeys" },
    { "signrawtransactionwithkey", 1, "privkeys" },
    { "signrawtransactionwithkey", 2, "prevtxs" },
    { "signrawtransactionwithwallet", 1, "prevtxs" },
    { "sendrawtransaction", 1, "allowhighfees" },
    { "sendrawtransaction", 2, "useDandelion" },
    { "testmempoolaccept", 0, "rawtxs" },
    { "testmempoolaccept", 1, "allowhighfees" },
    { "combinerawtransaction", 0, "txs" },
    { "fundrawtransaction", 1, "options" },
    { "fundrawtransaction", 2, "iswitness" },
    { "walletcreatefundedpsbt", 0, "inputs" },
    { "walletcreatefundedpsbt", 1, "outputs" },
    { "walletcreatefundedpsbt", 2, "locktime" },
    { "walletcreatefundedpsbt", 3, "options" },
    { "walletcreatefundedpsbt", 4, "bip32derivs" },
    { "walletprocesspsbt", 1, "sign" },
    { "walletprocesspsbt", 3, "bip32derivs" },
    { "createpsbt", 0, "inputs" },
    { "createpsbt", 1, "outputs" },
    { "createpsbt", 2, "locktime" },
    { "createpsbt", 3, "replaceable" },
    { "combinepsbt", 0, "txs"},
    { "finalizepsbt", 1, "extract"},
    { "converttopsbt", 1, "permitsigdata"},
    { "converttopsbt", 2, "iswitness"},
    { "gettxout", 1, "n" },
    { "gettxout", 2, "include_mempool" },
    { "gettxoutproof", 0, "txids" },
    { "lockunspent", 0, "unlock" },
    { "lockunspent", 1, "transactions" },
    { "importprivkey", 2, "rescan" },
    { "importaddress", 2, "rescan" },
    { "importaddress", 3, "p2sh" },
    { "importpubkey", 2, "rescan" },
    { "importmulti", 0, "requests" },
    { "importmulti", 1, "options" },
    { "verifychain", 0, "checklevel" },
    { "verifychain", 1, "nblocks" },
    { "getblockstats", 0, "hash_or_height" },
    { "getblockstats", 1, "stats" },
    { "pruneblockchain", 0, "height" },
    { "keypoolrefill", 0, "newsize" },
    { "getrawmempool", 0, "verbose" },
    { "estimatesmartfee", 0, "conf_target" },
    { "estimaterawfee", 0, "conf_target" },
    { "estimaterawfee", 1, "threshold" },
    { "prioritisetransaction", 1, "dummy" },
    { "prioritisetransaction", 2, "fee_delta" },
    { "setban", 2, "bantime" },
    { "setban", 3, "absolute" },
    { "setnetworkactive", 0, "state" },
    { "getmempoolancestors", 1, "verbose" },
    { "getmempooldescendants", 1, "verbose" },
    { "bumpfee", 1, "options" },
    { "logging", 0, "include" },
    { "logging", 1, "exclude" },
    { "disconnectnode", 1, "nodeid" },
    { "addwitnessaddress", 1, "p2sh" },
    { "recoveraddresses", 0, "count" },
    { "recoveraddresses", 1, "unused_buffer"},
    { "recoveraddresses", 2, "scan_from_block"},
    // Echo with conversion (For testing only)
    { "echojson", 0, "arg0" },
    { "echojson", 1, "arg1" },
    { "echojson", 2, "arg2" },
    { "echojson", 3, "arg3" },
    { "echojson", 4, "arg4" },
    { "echojson", 5, "arg5" },
    { "echojson", 6, "arg6" },
    { "echojson", 7, "arg7" },
    { "echojson", 8, "arg8" },
    { "echojson", 9, "arg9" },
    { "rescanblockchain", 0, "start_height"},
    { "rescanblockchain", 1, "stop_height"},
    { "createwallet", 1, "disable_private_keys"},
    { "mintzerocoin", 0, "amount"},
    { "mintzerocoin", 1, "allowbasecoin"},
    { "mintzerocoin", 2, "utxos"},
    { "spendzerocoin", 0, "amount"},
    { "spendzerocoin", 1, "mintchange"},
    { "spendzerocoin", 2, "minimizechange"},
    { "spendzerocoin", 3, "securitylevel"},
    { "spendzerocoin", 5, "denomination"},
    { "listmintedzerocoins", 0, "fVerbose"},
    { "listmintedzerocoins", 1, "fMatureOnly"},
    { "resetmintzerocoin", 0, "fullscan"},
    { "exportzerocoins", 0, "include_spent"},
    { "exportzerocoins", 1, "denomination"},
    { "importzerocoins", 0, "importdata"},
    { "generatemintlist", 0, "count"},
    { "generatemintlist", 1, "range"},
    { "searchdeterministiczerocoin", 0, "count"},
    { "searchdeterministiczerocoin", 1, "range"},
    { "searchdeterministiczerocoin", 2, "threads"},
    { "spendzerocoinmints", 0, "mints_list"},
    { "abandontransaction", 1, "remove_mempool"},
    { "restoreaddresses", 0, "generate_count"},
    { "showspendcaching", 0, "fVerbose"},
    { "startprecomputing", 0, "nBlockPerCycle"},
    { "setprecomputeblockpercycle", 0, "nBlockPerCycle"},
    { "startautospend", 1, "nNumberToSpend"},
    { "startautospend", 2, "nDenomination"},
    { "importlightwalletaddress", 2, "created_height"},
    { "importlightwalletaddress", 4, "num_prefix_bits"},
    { "importlightwalletaddress", 6, "bech32"},
    { "importstealthkeys", 2, "rescan"},
    { "getanonoutputs", 0, "inputsize"},
    { "getanonoutputs", 1, "ringsize"},
    { "getkeyimages", 0, "txdata"},
    { "checkkeyimages", 0, "key_images"},
    { "buildlightwallettx", 5, "txdata"},
    { "buildlightwallettx", 6, "dummydata"},
    { "getnewaddress", 1, "num_prefix_bits"},
    { "getnewaddress", 2, "prefix_num"},
    { "getnewaddress", 3, "bech32"},
    { "getnewaddress", 4, "makeV2"},
    { "getwatchonlytxes", 1, "starting_index"},
    { "getwatchonlytxes", 2, "batch_size"},
};

std::vector<RPCConvertParamInfo> GetRPCConvertParams()
{
    std::vector<RPCConvertParamInfo> v;
    for (const CRPCConvertParam& p : vRPCConvertParams)
        v.push_back({p.methodName, p.paramIdx, p.paramName});
    return v;
}

class CRPCConvertTable
{
private:
    std::set<std::pair<std::string, int>> members;
    std::set<std::pair<std::string, std::string>> membersByName;

public:
    CRPCConvertTable();

    bool convert(const std::string& method, int idx) {
        return (members.count(std::make_pair(method, idx)) > 0);
    }
    bool convert(const std::string& method, const std::string& name) {
        return (membersByName.count(std::make_pair(method, name)) > 0);
    }
};

CRPCConvertTable::CRPCConvertTable()
{
    const unsigned int n_elem =
        (sizeof(vRPCConvertParams) / sizeof(vRPCConvertParams[0]));

    for (unsigned int i = 0; i < n_elem; i++) {
        members.insert(std::make_pair(vRPCConvertParams[i].methodName,
                                      vRPCConvertParams[i].paramIdx));
        membersByName.insert(std::make_pair(vRPCConvertParams[i].methodName,
                                            vRPCConvertParams[i].paramName));
    }
}

static CRPCConvertTable rpcCvtTable;

/** Non-RFC4627 JSON parser, accepts internal values (such as numbers, true, false, null)
 * as well as objects and arrays.
 */
UniValue ParseNonRFCJSONValue(const std::string& strVal)
{
    UniValue jVal;
    if (!jVal.read(std::string("[")+strVal+std::string("]")) ||
        !jVal.isArray() || jVal.size()!=1)
        throw std::runtime_error(std::string("Error parsing JSON:")+strVal);
    return jVal[0];
}

UniValue RPCConvertValues(const std::string &strMethod, const std::vector<std::string> &strParams)
{
    UniValue params(UniValue::VARR);

    for (unsigned int idx = 0; idx < strParams.size(); idx++) {
        const std::string& strVal = strParams[idx];

        if (!rpcCvtTable.convert(strMethod, idx)) {
            // insert string value directly
            params.push_back(strVal);
        } else {
            // parse string as JSON, insert bool/number/object/etc. value
            params.push_back(ParseNonRFCJSONValue(strVal));
        }
    }

    return params;
}

UniValue RPCConvertNamedValues(const std::string &strMethod, const std::vector<std::string> &strParams)
{
    UniValue params(UniValue::VOBJ);

    for (const std::string &s: strParams) {
        size_t pos = s.find('=');
        if (pos == std::string::npos) {
            throw(std::runtime_error("No '=' in named argument '"+s+"', this needs to be present for every argument (even if it is empty)"));
        }

        std::string name = s.substr(0, pos);
        std::string value = s.substr(pos+1);

        if (!rpcCvtTable.convert(strMethod, name)) {
            // insert string value directly
            params.pushKV(name, value);
        } else {
            // parse string as JSON, insert bool/number/object/etc. value
            params.pushKV(name, ParseNonRFCJSONValue(value));
        }
    }

    return params;
}
