
#include <vector>
#include <string>
#include <cstdint>
#include "Utils.hpp"
#include "DnsBuilder.hpp"
#include "CvcCodec.hpp"
#include "Fragmentation.hpp"

namespace DnsBuilder {

    uint16_t getRandomTransactionId() {
        std::vector<uint8_t> bytes = Utils::generateSecureRandomBytes(2);
        
        if (bytes.empty()) {
            return 0;
        }
        
        return static_cast<uint16_t>((bytes[0] << 8) | bytes[1]);
    }

    uint16_t getRandomQType() {
        std::vector<uint16_t> qtypes = {
            QTYPE_TXT, QTYPE_A, QTYPE_AAAA, QTYPE_CNAME, QTYPE_MX
        };

        std::vector<int> weights = {
            43, 30, 12, 8, 7
        };

        static std::random_device rd;
        static std::mt19937 gen(rd());
        std::discrete_distribution<> dist(weights.begin(), weights.end());

        int randomIndex = dist(gen);

        return qtypes[randomIndex];
    }

    std::vector<uint8_t> encodeDomainName(const std::string& domain) {
        std::vector<std::string> domainParts = Utils::splitString(domain, '.');
        std::vector<uint8_t> encodedDomain;

        if (domainParts.empty()) {
            return {};
        }

        for (std::string& part : domainParts) {
            encodedDomain.push_back(static_cast<uint8_t>(part.size()));
            encodedDomain.insert(encodedDomain.end(), part.begin(), part.end());
        }

        encodedDomain.push_back(static_cast<uint8_t>(0x00));

        return encodedDomain;
    }

    std::vector<uint8_t> buildRawDnsQuery(const std::string& domain, uint16_t qType, uint16_t transactionId) {
        
        if (domain.size() == 0) {
            return {};
        }

        std::vector<uint8_t> packet;

        std::vector<uint8_t> encodedDomain = encodeDomainName(domain);

        packet.reserve(12 + encodedDomain.size() + 4);

        packet.push_back((transactionId >> 8) & 0xFF);
        packet.push_back(transactionId & 0xFF);

        packet.push_back(0x01);
        packet.push_back(0x00);

        packet.push_back(0x00);
        packet.push_back(0x01);

        packet.push_back(0x00);
        packet.push_back(0x00);

        packet.push_back(0x00);
        packet.push_back(0x00);

        packet.push_back(0x00);
        packet.push_back(0x00);

        packet.insert(packet.end(), encodedDomain.begin(), encodedDomain.end());

        packet.push_back((qType >> 8) & 0xFF);
        packet.push_back(qType & 0xFF);

        packet.push_back((QCLASS_IN >> 8) & 0xFF);
        packet.push_back(QCLASS_IN & 0xFF);

        return packet;

    }

    DnsMessageResult buildDnsMessage(const std::vector<uint8_t>& messageBytes, size_t chunkSize) {
        
        DnsMessageResult result;
        result.sessionId = 0;

        if (messageBytes.empty()) {
            return result;
        }

        Fragmentation::FragmentResult fragmentResult = Fragmentation::fragmentMessage(messageBytes, chunkSize);

        
        if (fragmentResult.chunks.empty()) {
            return result;
        }

        result.sessionId = fragmentResult.sessionId;

        for (const std::vector<uint8_t>& chunk : fragmentResult.chunks) {
            std::string cvcEncodedDomain = CvcCodec::encodeBytesToDomain(chunk);
            uint16_t qType = getRandomQType();
            uint16_t transactionId = getRandomTransactionId();
            std::vector<uint8_t> dnsPacket = buildRawDnsQuery(cvcEncodedDomain, qType, transactionId);

            result.dnsPackets.push_back(dnsPacket);
        }

        return result;
    }

    std::vector<uint8_t> buildDnsPollQuery() {
        std::vector<uint8_t> markerBytes = Fragmentation::buildMarkerPacket(Fragmentation::TYPE_POLL);
        std::string cvcEncodedDomain = CvcCodec::encodeBytesToDomain(markerBytes);
        uint16_t transactionId = getRandomTransactionId();
        std::vector<uint8_t> dnsPacket = buildRawDnsQuery(cvcEncodedDomain, QTYPE_TXT, transactionId);
        return dnsPacket;
    }

    std::vector<uint8_t> buildDnsHeartbeatQuery() {
        std::vector<uint8_t> markerBytes = Fragmentation::buildMarkerPacket(Fragmentation::TYPE_HEARTBEAT);
        std::string cvcEncodedDomain = CvcCodec::encodeBytesToDomain(markerBytes);
        uint16_t transactionId = getRandomTransactionId();
        uint16_t qType = getRandomQType();
        std::vector<uint8_t> dnsPacket = buildRawDnsQuery(cvcEncodedDomain, qType, transactionId);

        return dnsPacket;
    }

}