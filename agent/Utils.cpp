#include "Utils.hpp"

namespace Utils
{

    std::vector<std::string> splitString(const std::string &str, char delimiter)
    {
        std::string strToSplit = str;

        for (size_t idx = 0; idx < strToSplit.length(); idx++)
        {
            if (strToSplit[idx] == delimiter)
            {
                strToSplit[idx] = ' ';
            }
        }

        std::vector<std::string> parts;
        std::istringstream strm(strToSplit);
        std::string part;

        while (strm >> part)
        {
            parts.push_back(part);
        }

        return parts;
    }

    std::string toLowerCase(const std::string& str) {
        
        std::string stringToLower = str;

        std::transform(stringToLower.begin(), stringToLower.end(), stringToLower.begin(),
            [](unsigned char c){return std::tolower(c);});

        return stringToLower;
    }

    void appendVector(std::vector<uint8_t>& dest, const std::vector<uint8_t>& source) {
        dest.insert(dest.end(), source.begin(), source.end());
    }

    void packUint16BigEndian(std::vector<uint8_t>& buffer, uint16_t value) {
        uint8_t firstByte = static_cast<uint8_t>((value >> 8) & 0xFF);
        uint8_t secondByte =  static_cast<uint8_t>(value & 0xFF);
        buffer.push_back(firstByte);
        buffer.push_back(secondByte);
    }

    uint16_t unpackUint16BigEndian(const std::vector<uint8_t>& buffer, size_t offset) {

        if ((offset + 1) >= buffer.size()) {
            return 0;
        }

        uint16_t unpackedInt = (static_cast<uint16_t>(buffer[offset]) << 8) | 
                                static_cast<uint16_t>(buffer[offset + 1]);

        return unpackedInt;
    }

    uint8_t generateRandomByte() {
        thread_local std::random_device rd;
        thread_local std::mt19937 engine(rd());

        std::uniform_int_distribution<uint16_t> dist(0, 255);
        uint8_t randomByte = static_cast<uint8_t>(dist(engine));

        return randomByte;
    }

    uint16_t generateRandomUInt16(uint16_t min, uint16_t max) {
        thread_local std::random_device rd;
        thread_local std::mt19937 engine(rd());

        std::uniform_int_distribution<uint16_t> dist(min, max);

        return static_cast<uint16_t>(dist(engine));
    }

    std::vector<uint8_t> generateSecureRandomBytes(size_t length) {
        std::random_device rd;
        std::vector<uint8_t> secureBytes;

        for (int idx = 0; idx < length; idx++) {
            secureBytes.push_back(static_cast<uint8_t>(rd() & 0xFF));
        }

        return secureBytes;
    }
    
    std::vector<uint8_t> encodeToBytes(const std::string& str) {
        return std::vector<uint8_t>(str.begin(), str.end());
    }

    std::string decodeBytes(const std::vector<uint8_t>& vec) {
        return std::string(vec.begin(), vec.end());
    }

    std::string randomChoice(const std::vector<std::string>(& vec)) {
        if (vec.size() <= 0) {
            throw std::invalid_argument("");
        }
        return vec[generateRandomUInt16(static_cast<uint16_t>(0), static_cast<uint16_t>(vec.size() - 1))];
    }

    std::vector<uint8_t> hmacSHA256(const std::vector<uint8_t>& sharedSecret, const std::vector<uint8_t>& message) {
        std::string mac;

        try {
            CryptoPP::HMAC<CryptoPP::SHA256> hmac(sharedSecret.data(), sharedSecret.size());

            CryptoPP::ArraySource(message.data(), message.size(), true,
                new CryptoPP::HashFilter(hmac,
                    new CryptoPP::StringSink(mac)
                )
            );
        }
        catch (const CryptoPP::Exception& e) {
            return {};
        }

        return std::vector<uint8_t>(mac.begin(), mac.end());
    }

    bool ConstantTimeDigestCompare(std::vector<uint8_t> a, std::vector<uint8_t> b) {
        if (a.size() != b.size()) {
            return false;
        }

        int result = 0;

        for (int i = 0; i < a.size(); i++) {
            result |= a[i] ^ b[i];
        }

        return (result == 0);
    }
}