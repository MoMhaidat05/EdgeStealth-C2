#pragma once
#include <stdexcept>
#include "Utils.hpp"

namespace CvcCodec {
    std::string valueToSyllable(const uint16_t value);
    uint16_t syllableToValue(const std::string& syllable);

    bool isValidCvc(const std::string data);

    std::string encodeBytesToDomain(const std::vector<uint8_t>& bytes);
    std::vector<uint8_t> decodeDomainToBytes(const std::string domain);
}