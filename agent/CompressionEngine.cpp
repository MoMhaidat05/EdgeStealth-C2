#include "CompressionEngine.hpp"
#include "Utils.hpp"

std::vector<uint8_t> CompressionEngine::Compress(const std::vector<uint8_t>& data) {
        
    if (data.empty()) {
        return {};
    }

    std::string compressedData = "";
    try {
        CryptoPP::ArraySource(data.data(), data.size(), true,
            new CryptoPP::ZlibCompressor(
                new CryptoPP::StringSink(compressedData)
            )
        );
        return std::vector<uint8_t>(compressedData.begin(), compressedData.end());
    }
    catch (const CryptoPP::Exception& e) {
        return {};
    }
    }
std::vector<uint8_t> CompressionEngine::Decompress(const std::vector<uint8_t>& data) {
        
    if (data.empty()) {
        return {};
    }
    
    std::string decompressedData = "";
    try {
        CryptoPP::ArraySource(data.data(), data.size(), true,
            new CryptoPP::ZlibDecompressor(
                new CryptoPP::StringSink(decompressedData)
            )
        );

        return std::vector<uint8_t>(decompressedData.begin(), decompressedData.end());
    }
    catch (const CryptoPP::Exception& e) {
        return {};
    }
    }