#pragma once

#include <vector>
#include <string>
#include <cstdint>

namespace DnsBuilder {

    constexpr uint16_t QTYPE_A = 1;
    constexpr uint16_t QTYPE_CNAME = 5;
    constexpr uint16_t QTYPE_MX = 15;
    constexpr uint16_t QTYPE_TXT = 16;
    constexpr uint16_t QTYPE_AAAA = 28;

    constexpr uint16_t QCLASS_IN = 1;

    struct DnsMessageResult {
        uint16_t sessionId;
        std::vector<std::vector<uint8_t>> dnsPackets;
    };

    uint16_t getRandomTransactionId();

    uint16_t getRandomQType();

    std::vector<uint8_t> encodeDomainName(const std::string& domain);

    std::vector<uint8_t> buildRawDnsQuery(const std::string& domain, uint16_t qType, uint16_t transactionId);

    DnsMessageResult buildDnsMessage(const std::vector<uint8_t>& messageBytes, size_t chunkSize);

    std::vector<uint8_t> buildDnsPollQuery();

    std::vector<uint8_t> buildDnsHeartbeatQuery();

}