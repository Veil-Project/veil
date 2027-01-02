// Copyright (c) 2013-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <test/data/sighash.json.h>
#include <hash.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <serialize.h>
#include <streams.h>
#include <test/test_veil.h>
#include <util/system.h>
#include <util/strencodings.h>
#include <version.h>

#include <iostream>

#include <boost/test/unit_test.hpp>

#include <univalue.h>

extern UniValue read_json(const std::string& jsondata);

// Independent reference implementation of Veil's legacy (SigVersion::BASE)
// SignatureHash, used to cross-check the production SignatureHash. It builds the
// signing preimage field-by-field (matching the documented legacy algorithm and
// Veil's vpout output model) rather than calling the production serializer, so a
// regression in production SignatureHash is still caught. Note the Veil-specific
// details: real outputs serialize as CTxOutBase (type byte + fields) via
// `*vpout[i]`, while SIGHASH_SINGLE's non-signed outputs serialize as a default
// Bitcoin-style CTxOut(), exactly as CTransactionSignatureSerializer does.
uint256 static SignatureHashOld(CScript scriptCode, const CTransaction& txTo, unsigned int nIn, int nHashType)
{
    static const uint256 one(uint256S("0000000000000000000000000000000000000000000000000000000000000001"));
    if (nIn >= txTo.vin.size())
        return one;

    const bool fAnyoneCanPay = !!(nHashType & SIGHASH_ANYONECANPAY);
    const bool fHashSingle = (nHashType & 0x1f) == SIGHASH_SINGLE;
    const bool fHashNone = (nHashType & 0x1f) == SIGHASH_NONE;

    if (fHashSingle && nIn >= txTo.vpout.size())
        return one;

    // In case concatenating two scripts ends up with two codeseparators,
    // or an extra one at the end, this prevents all those possible incompatibilities.
    FindAndDelete(scriptCode, CScript(OP_CODESEPARATOR));

    CHashWriter ss(SER_GETHASH, SERIALIZE_TRANSACTION_NO_WITNESS);

    // nVersion
    ss << txTo.nVersion;

    // vin
    unsigned int nInputs = fAnyoneCanPay ? 1 : txTo.vin.size();
    WriteCompactSize(ss, nInputs);
    for (unsigned int i = 0; i < nInputs; i++) {
        unsigned int nInput = fAnyoneCanPay ? nIn : i;
        ss << txTo.vin[nInput].prevout;
        if (nInput != nIn)
            ss << CScript();            // blank out other inputs' signatures
        else
            ss << scriptCode;           // code-separators already removed above
        if (nInput != nIn && (fHashSingle || fHashNone))
            ss << (int)0;               // let the others update at will
        else
            ss << txTo.vin[nInput].nSequence;
    }

    // vpout
    unsigned int nOutputs = fHashNone ? 0 : (fHashSingle ? nIn + 1 : txTo.vpout.size());
    WriteCompactSize(ss, nOutputs);
    for (unsigned int i = 0; i < nOutputs; i++) {
        if (fHashSingle && i != nIn)
            ss << CTxOut();             // not locked in: default (Bitcoin-style) output
        else
            ss << *txTo.vpout[i].get();
    }

    // nLockTime and sighash type
    ss << txTo.nLockTime;
    ss << nHashType;
    return ss.GetHash();
}

void static RandomScript(CScript &script) {
    static const opcodetype oplist[] = {OP_FALSE, OP_1, OP_2, OP_3, OP_CHECKSIG, OP_IF, OP_VERIF, OP_RETURN, OP_CODESEPARATOR};
    script = CScript();
    int ops = (InsecureRandRange(10));
    for (int i=0; i<ops; i++)
        script << oplist[InsecureRandRange(sizeof(oplist)/sizeof(oplist[0]))];
}

void static RandomTransaction(CMutableTransaction &tx, bool fSingle) {
    tx.nVersion = InsecureRand32();
    tx.vin.clear();
    tx.vpout.clear();
    tx.nLockTime = (InsecureRandBool()) ? InsecureRand32() : 0;
    int ins = (InsecureRandBits(2)) + 1;
    int outs = fSingle ? ins : (InsecureRandBits(2)) + 1;
    for (int in = 0; in < ins; in++) {
        tx.vin.push_back(CTxIn());
        CTxIn &txin = tx.vin.back();
        txin.prevout.hash = InsecureRand256();
        txin.prevout.n = InsecureRandBits(2);
        RandomScript(txin.scriptSig);
        txin.nSequence = (InsecureRandBool()) ? InsecureRand32() : (unsigned int)-1;
    }
    for (int out = 0; out < outs; out++) {
        tx.vpout.push_back(MAKE_OUTPUT<CTxOutStandard>());
        auto &pout = tx.vpout.back();
        pout->SetValue(InsecureRandRange(100000000));
        CScript scriptPubKey;
        RandomScript(scriptPubKey);
        pout->SetScriptPubKey(scriptPubKey);
    }
}

BOOST_FIXTURE_TEST_SUITE(sighash_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(sighash_test)
{
    SeedInsecureRand(false);

    #if defined(PRINT_SIGHASH_JSON)
    std::cout << "[\n";
    std::cout << "\t[\"raw_transaction, script, input_index, hashType, signature_hash (result)\"],\n";
    int nRandomTests = 500;
    #else
    int nRandomTests = 50000;
    #endif
    for (int i=0; i<nRandomTests; i++) {
        int nHashType = InsecureRand32();
        CMutableTransaction txTo;
        RandomTransaction(txTo, (nHashType & 0x1f) == SIGHASH_SINGLE);
        CScript scriptCode;
        RandomScript(scriptCode);
        int nIn = InsecureRandRange(txTo.vin.size());

        uint256 sh, sho;
        sho = SignatureHashOld(scriptCode, txTo, nIn, nHashType);

        CAmount amount = 0;
        std::vector<uint8_t> vchAmount(8);
        memcpy(&vchAmount[0], &amount, 8);
        sh = SignatureHash(scriptCode, txTo, nIn, nHashType, vchAmount, SigVersion::BASE);
        #if defined(PRINT_SIGHASH_JSON)
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << txTo;

        std::cout << "\t[\"" ;
        std::cout << HexStr(ss) << "\", \"";
        std::cout << HexStr(scriptCode) << "\", ";
        std::cout << nIn << ", ";
        std::cout << nHashType << ", \"";
        std::cout << sho.GetHex() << "\"]";
        if (i+1 != nRandomTests) {
          std::cout << ",";
        }
        std::cout << "\n";
        #endif
        BOOST_CHECK(sh == sho);
    }
    #if defined(PRINT_SIGHASH_JSON)
    std::cout << "]\n";
    #endif
}

// Goal: check that SignatureHash generates correct hash
BOOST_AUTO_TEST_CASE(sighash_from_data)
{
    UniValue tests = read_json(std::string(json_tests::sighash, json_tests::sighash + sizeof(json_tests::sighash)));

    for (unsigned int idx = 0; idx < tests.size(); idx++) {
        UniValue test = tests[idx];
        std::string strTest = test.write();
        if (test.size() < 1) // Allow for extra stuff (useful for comments)
        {
            BOOST_ERROR("Bad test: " << strTest);
            continue;
        }
        if (test.size() == 1) continue; // comment

        std::string raw_tx, raw_script, sigHashHex;
        int nIn, nHashType;
        uint256 sh;
        CTransactionRef tx;
        CScript scriptCode = CScript();

        try {
          // deserialize test data
          raw_tx = test[0].get_str();
          raw_script = test[1].get_str();
          nIn = test[2].get_int();
          nHashType = test[3].get_int();
          sigHashHex = test[4].get_str();

          CDataStream stream(ParseHex(raw_tx), SER_NETWORK, PROTOCOL_VERSION);
          stream >> tx;

          CValidationState state;
          BOOST_CHECK_MESSAGE(CheckTransaction(*tx, state), strTest);
          BOOST_CHECK(state.IsValid());

          std::vector<unsigned char> raw = ParseHex(raw_script);
          scriptCode.insert(scriptCode.end(), raw.begin(), raw.end());
        } catch (...) {
          BOOST_ERROR("Bad test, couldn't deserialize data: " << strTest);
          continue;
        }

        CAmount amount = 0;
        std::vector<uint8_t> vchAmount(8);
        memcpy(&vchAmount[0], &amount, 8);
        sh = SignatureHash(scriptCode, *tx, nIn, nHashType, vchAmount, SigVersion::BASE);
        BOOST_CHECK_MESSAGE(sh.GetHex() == sigHashHex, strTest);
    }
}
BOOST_AUTO_TEST_SUITE_END()
