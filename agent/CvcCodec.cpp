#include "Utils.hpp"

const std::string C_START = "bcdfghjklmnprstvwxz";
const std::string VOWELS = "aeiouy";
const std::string C_END   = "bcdfgklmnprstxz";
const std::vector<std::string> INFRA_KEYWORDS = {"api", "cdn", "assets", "static", "images", "auth", "www"};
const std::vector<std::string> SAFE_TLDS = {"io", "co", "uk", "us", "eu", "dev", "app", "org"};
const std::vector<std::string> IGNORE_WORDS = {
    "org", "io", "eu", "us", "uk", "co", "dev", "app",
    "api", "cdn", "assets", "static", "images", "auth", "www",
};
namespace CvcCodec {
    
    bool isValidCvc(const std::string& data) {
        if (data.size() != 3) return false;
        
        return (C_START.find(data[0]) != std::string::npos &&
                VOWELS.find(data[1]) != std::string::npos &&
                C_END.find(data[2]) != std::string::npos);
    }

    std::string valueToSyllable(const uint16_t value) {
        int extracted10Bits = value & 0x3FF; 
        
        int idx_end = extracted10Bits % 15;
        extracted10Bits /= 15;

        int idx_vow = extracted10Bits % 6;
        extracted10Bits /= 6;

        int idx_start = extracted10Bits % 19;

        std::string syllable = "";
        syllable += C_START[idx_start];
        syllable += VOWELS[idx_vow];
        syllable += C_END[idx_end];

        return syllable;
    }

    uint16_t syllableToValue(const std::string& syllable) {
        if (!isValidCvc(syllable)) {
            throw std::invalid_argument("");
        }

        uint8_t idx1 = C_START.find(syllable[0]);
        uint8_t idx2 = VOWELS.find(syllable[1]);
        uint8_t idx3 = C_END.find(syllable[2]);

        uint16_t value = idx3 + (idx2 * 15) + (idx1 * 90);

        return value;
    }


    std::string encodeBytesToDomain(const std::vector<uint8_t>& bytes) {
        if (bytes.empty()) {
            throw std::invalid_argument("Empty bytes array");
        }

        std::string domain = "";
        std::vector<std::string> cvcList;

        uint32_t buffer = 0;
        int bitsLeft = 0;
        
        int bytesSizeInBits = bytes.size() * 8;

        uint8_t numberOfChunksNeeded = (8 + bytesSizeInBits + 8 + 9) / 10;
        int paddingNeeded = (numberOfChunksNeeded * 10) - (bytesSizeInBits + 16);

        if (paddingNeeded > 0) {
            uint16_t randomPadding = Utils::generateRandomUInt16((1 << (paddingNeeded - 1)), ((1 << paddingNeeded) - 1));
            buffer = (buffer << paddingNeeded) | randomPadding;
            bitsLeft += paddingNeeded;
        }

        uint8_t prefix = Utils::generateRandomByte();
        buffer = (buffer << 8) | prefix;
        bitsLeft += 8;

        while (bitsLeft >= 10) {
            bitsLeft -= 10;
            uint16_t extracted10Bits = static_cast<uint16_t>((buffer >> bitsLeft) & 0x3FF);
            cvcList.push_back(valueToSyllable(extracted10Bits));
        }

        for (size_t idx = 0; idx < bytes.size(); idx++) {
            buffer = (buffer << 8) | bytes[idx];
            bitsLeft += 8;

            while (bitsLeft >= 10) {
                bitsLeft -= 10;
                uint16_t extracted10Bits = static_cast<uint16_t>((buffer >> bitsLeft) & 0x3FF);
                cvcList.push_back(valueToSyllable(extracted10Bits));
            }
        }

        buffer = (buffer << 8) | static_cast<uint8_t>(bytes.size());
        bitsLeft += 8;

        while (bitsLeft >= 10) {
            bitsLeft -= 10;
            uint16_t extracted10Bits = static_cast<uint16_t>((buffer >> bitsLeft) & 0x3FF);
            cvcList.push_back(valueToSyllable(extracted10Bits));
        }

        const int MAX_CVC_PER_LABEL = 4;
        const int MAX_DATA_LABELS = 3;

        int cvcListSize = cvcList.size();
        int idx = 0;
        int labelsLeft = MAX_DATA_LABELS;
        std::vector<std::string> dataLabels;

        
        while (idx < cvcListSize && labelsLeft > 0) {
            std::string label = "";
            int remainingCvcs = cvcListSize - idx;
            int take;
            if (labelsLeft == 1) {
                take = std::min(MAX_CVC_PER_LABEL, remainingCvcs);
            } else {
                int minTake = std::max(1, remainingCvcs - (labelsLeft - 1) * MAX_CVC_PER_LABEL);
                int maxTake = std::min(remainingCvcs, MAX_CVC_PER_LABEL);
                take = Utils::generateRandomUInt16(static_cast<uint16_t>(minTake), static_cast<uint16_t>(maxTake));
            }
            
            for (int i = 0; i < take; i++) {
                label += cvcList[idx + i];
            }
            idx += take;
            dataLabels.push_back(label);
            labelsLeft -= 1;
        }

        std::string keyword = Utils::randomChoice(INFRA_KEYWORDS);
        std::string tld = Utils::randomChoice(SAFE_TLDS);

        domain += keyword + ".";
        for (int i = 0; i < dataLabels.size(); i++) {
            domain += dataLabels[i] + ".";
        }
        domain += tld;

        return domain;
    }
    std::vector<uint8_t> decodeDomainToBytes(const std::string domain) {
        std::vector<uint8_t> bytes;

        std::vector<std::string> domainParts = Utils::splitString(Utils::toLowerCase(domain), '.');
        std::vector<std::string> syllables;

        for (int idx = 0; idx < domainParts.size(); idx++) {
            std::string part = domainParts[idx];
            bool ignoredWord = false;
            for (std::string ignoreWord : IGNORE_WORDS) {
                if (part == ignoreWord) {
                    ignoredWord = true;
                    break;
                }
            }
            if (ignoredWord) {
                continue;
            }

            if ((part.size() == 0) || (part.size() % 3 != 0)) {
                continue;
            }

            int loops = part.size() / 3;
            std::vector<std::string> partSyllables;
            bool allValid = true;
            for (int i = 0; i < loops; i++) {
                std::string syllable = "";
                for (int j = 0; j < 3; j++) {
                    syllable += part[j + (3 * i)];
                }
                if(!(isValidCvc(syllable))) {
                    allValid = false;
                    break;
                } else {
                    partSyllables.push_back(syllable);
                }
            }

            if (allValid && !(partSyllables.empty())){
                for (std::string syl : partSyllables) {
                    syllables.push_back(syl);
                }
            }
        }

        if (syllables.empty()) {
            return std::vector<uint8_t>();
        }

        uint32_t buffer = 0;
        uint8_t bitsLeft = 0;
        for (std::string syl : syllables) {
            uint16_t value = syllableToValue(syl);
            buffer = (buffer << 10) | value;
            bitsLeft += 10;
            while (bitsLeft >= 8) {
                bytes.push_back(((buffer >> (bitsLeft - 8)) & 0xFF));
                bitsLeft -= 8;
            }
        }

        if (bytes.size() < 2) {
            return std::vector<uint8_t>();
        }

        uint8_t originalLength = bytes.back();

        if (originalLength == 0 || bytes.size() < (size_t)(originalLength + 2)) {
            return std::vector<uint8_t>();
        }

        std::vector<uint8_t> originalData;

        auto startIt = bytes.end() - 1 - originalLength;
        auto endIt = bytes.end() - 1;

        originalData.assign(startIt, endIt);

        return originalData;
    }
}