#pragma once

#include <vector>
#include <cstdint>
#include "cryptopp/zlib.h"
#include "cryptopp/filters.h"

class CompressionEngine {
public:
    static std::vector<uint8_t> Compress(const std::vector<uint8_t>& data);
    static std::vector<uint8_t> Decompress(const std::vector<uint8_t>& data);
};
