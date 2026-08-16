#pragma once
#include <vector>
#include <string>
#include <cstdint>
#include <sstream>
#include <algorithm>
#include <cctype>
#include <random>
#include <iomanip>
#include "cryptopp/hmac.h"
#include "cryptopp/sha.h"
#include "cryptopp/filters.h"
#include "cryptopp/hex.h"

namespace Utils {

    uint8_t generateRandomByte();
    
    uint16_t generateRandomUInt16(uint16_t min, uint16_t max);
    
    std::vector<uint8_t> generateSecureRandomBytes(size_t length);

    void packUint16BigEndian(std::vector<uint8_t>& buffer, uint16_t value);
    
    uint16_t unpackUint16BigEndian(const std::vector<uint8_t>& buffer, size_t offset);
    
    void appendVector(std::vector<uint8_t>& dest, const std::vector<uint8_t>& source);

    std::vector<std::string> splitString(const std::string& str, char delimiter);
    
    std::string toLowerCase(const std::string& str);

    std::vector<uint8_t> encodeToBytes(const std::string& str);

    std::string decodeBytes(const std::vector<uint8_t>& vec);

    std::string randomChoice(const std::vector<std::string>(& vec));

    std::vector<uint8_t> hmacSHA256(const std::vector<uint8_t>& sharedSecret, const std::vector<uint8_t>& message);

    bool ConstantTimeDigestCompare(std::vector<uint8_t> a, std::vector<uint8_t> b);
}