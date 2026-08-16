#pragma once

#include <vector>
#include <cstdint>
#include "Utils.hpp"


namespace Fragmentation {

    const std::string SHARED_SECRET = "UDB33_s3cr3t_k3y_2026!";
    constexpr uint8_t TYPE_HEARTBEAT = 0x02;
    constexpr uint8_t TYPE_POLL = 0x03;

    struct FragmentResult {
        uint16_t sessionId;
        std::vector<std::vector<uint8_t>> chunks;
    };

    struct UnpackResult {
        bool success;
        uint16_t sessionId;
        uint16_t index;
        uint16_t total;
        std::vector<uint8_t> chunkData;
    };

    struct MarkerVerifyResult {
        bool success;
        uint8_t markerType;
    };

    struct sessionBuffer {
        uint16_t totalExpected;

        std::map<uint16_t, std::vector<uint8_t>> receivedChunks;
    };

    uint16_t deriveMask(uint8_t nonceByte);

    uint8_t computeAuth(uint8_t nonceByte, uint16_t sessionId, uint16_t index, uint16_t total, const std::vector<uint8_t>& data);

    uint8_t computeMarkerAuth(uint8_t nonceByte, uint8_t markerType);

    FragmentResult fragmentMessage(const std::vector<uint8_t>& messageBytes, size_t chunkSize, int sizeJitter = 3);

    UnpackResult verifyAndUnpack(const std::vector<uint8_t>& rawPacketBytes);

    std::vector<uint8_t> buildMarkerPacket(uint8_t markerType);

    MarkerVerifyResult verifyMarker(const std::vector<uint8_t>& rawBytes);

    std::vector<uint16_t> checkMissingPackets(const sessionBuffer& buffer);

}