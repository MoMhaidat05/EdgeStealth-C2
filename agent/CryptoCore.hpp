#pragma once
#include <vector>
#include <string>
#include <sstream>
#include <cstdint>
#include <cryptopp/osrng.h>
#include <cryptopp/hkdf.h>
#include <cryptopp/sha.h>
#include <cryptopp/gcm.h>
#include <cryptopp/aes.h>
#include <cryptopp/filters.h>
#include <cryptopp/eccrypto.h>
#include <cryptopp/oids.h>
#include <cryptopp/base64.h>

namespace CryptoCore {

    struct CryptoResult {
        bool success;
        std::vector<uint8_t> data;
        std::string errorMessage;
    };

    struct HandshakeInitResult {
        bool success;
        std::string payloadText;
        std::string privKeyPem;
        std::string errorMessage;
    };

    struct HandshakeVerifyResult {
        bool success;
        std::vector<uint8_t> masterKey;
        std::string errorMessage;
    };


    CryptoResult encryptSymmetric(const std::vector<uint8_t>& message, const std::vector<uint8_t>& masterKey);

    CryptoResult decryptSymmetric(const std::vector<uint8_t>& binaryPayload, const std::vector<uint8_t>& masterKey);


    HandshakeInitResult handshakeInitiate();

    std::string extractBase64FromPem(const std::string& pem);

    HandshakeVerifyResult handshakeVerify(const std::vector<uint8_t>& responsePayload, 
                                          const std::string& victimPrivKeyPem, 
                                          const std::string& attackerStaticPubKeyPem);
}