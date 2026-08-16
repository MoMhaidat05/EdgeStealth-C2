#include "Fragmentation.hpp"
#include "Utils.hpp"

namespace Fragmentation {

    uint16_t deriveMask(uint8_t nonceByte) {
        std::vector<uint8_t> hmacVec = Utils::hmacSHA256(Utils::encodeToBytes(SHARED_SECRET), { nonceByte });
        uint16_t hmac = (hmacVec[0] << 8) | hmacVec[1];
        return hmac;
    }

    uint8_t computeAuth(uint8_t nonceByte, uint16_t sessionId, uint16_t index, uint16_t total, const std::vector<uint8_t>& data) {
        std::vector<uint8_t> messageBytes;
        messageBytes.reserve(7 + data.size());

        messageBytes.push_back(nonceByte);
        messageBytes.push_back(((sessionId >> 8) & 0xFF));
        messageBytes.push_back((sessionId & 0xFF));
        messageBytes.push_back(((index >> 8) & 0xFF));
        messageBytes.push_back((index & 0xFF));
        messageBytes.push_back(((total >> 8) & 0xFF));
        messageBytes.push_back((total & 0xFF));

        messageBytes.insert(messageBytes.end(), data.begin(), data.end());

        std::vector<uint8_t> hmac = Utils::hmacSHA256(Utils::encodeToBytes(SHARED_SECRET), messageBytes);

        if (hmac.empty()) return 0;
        return hmac[0];
    }

    uint8_t computeMarkerAuth(uint8_t nonceByte, uint8_t markerType) {
        std::vector<uint8_t> messageBytes;
        messageBytes.reserve(2);

        messageBytes.push_back(nonceByte);
        messageBytes.push_back(markerType);

        std::vector<uint8_t> hmac = Utils::hmacSHA256(Utils::encodeToBytes(SHARED_SECRET), messageBytes);
        return hmac[0];
    }

    std::vector<uint8_t> buildMarkerPacket(uint8_t markerType) {
        std::vector<uint8_t> nonce = Utils::generateSecureRandomBytes(1);
        uint8_t auth = computeMarkerAuth(nonce[0], markerType);

        std::vector<uint8_t> markerPacket;
        markerPacket.reserve(3);

        markerPacket.push_back(nonce[0]);
        markerPacket.push_back(auth);
        markerPacket.push_back(markerType);

        return markerPacket;
    }

    MarkerVerifyResult verifyMarker(const std::vector<uint8_t>& rawBytes) {
        MarkerVerifyResult result;
        result.success = false;
        if (rawBytes.size() != 3) {
            return result;
        }

        uint8_t nonce = rawBytes[0];
        uint8_t auth = rawBytes[1];
        uint8_t markerType = rawBytes[2];

        if ((markerType != TYPE_HEARTBEAT) && (markerType != TYPE_POLL)) {
            return result;
        }

        uint8_t expectedAuth = computeMarkerAuth(nonce, markerType);

        if (!(Utils::ConstantTimeDigestCompare({ auth }, { expectedAuth }))) {
            return result;
        }

        result.markerType = markerType;
        result.success = true;

        return result;
    }

    FragmentResult fragmentMessage(const std::vector<uint8_t>& messageBytes, size_t chunkSize, int sizeJitter) {
        FragmentResult result;

        std::vector<uint8_t> sessionIdVec = Utils::generateSecureRandomBytes(2);
        uint16_t sessionId = (sessionIdVec[0] << 8) | sessionIdVec[1];
        result.sessionId = sessionId;

        int headerSize = 8;

        int dataPerChunk = static_cast<int>(chunkSize) - headerSize;
        if (dataPerChunk <= 0) {
            dataPerChunk = 1;
        }

        int maxJitter = std::min(sizeJitter, dataPerChunk - 1);
        if (maxJitter < 0) {
            maxJitter = 0;
        }

        std::vector<std::vector<uint8_t>> parts;
        size_t offset = 0;

        while (offset < messageBytes.size()) {
            uint16_t jitter = Utils::generateRandomUInt16(0, maxJitter);
            int actualSize = dataPerChunk - jitter;
            size_t end = std::min((offset + actualSize), messageBytes.size());
            std::vector<uint8_t> chunk(messageBytes.begin() + offset, messageBytes.begin() + end);

            parts.push_back(chunk);
            offset = end;
        }

        uint16_t total = parts.size();
        std::vector<std::vector<uint8_t>> chunks;

        for (size_t i = 0; i < parts.size(); i++) {
            const std::vector<uint8_t>& part = parts[i];
            uint8_t nonce = Utils::generateSecureRandomBytes(1)[0];
            uint16_t mask = deriveMask(nonce);

            uint16_t xoredSessionId = sessionId ^ mask;
            uint16_t xoredIndex = static_cast<uint16_t>(i) ^ mask;
            uint16_t xoredTotal = total ^ mask;

            uint8_t auth = computeAuth(nonce, sessionId, static_cast<uint16_t>(i), total, part);

            std::vector<uint8_t> chunk;
            chunk.reserve(8 + part.size());

            chunk.push_back(nonce);
            chunk.push_back(auth);

            chunk.push_back((xoredSessionId >> 8) & 0xFF);
            chunk.push_back(xoredSessionId & 0xFF);

            chunk.push_back((xoredIndex >> 8) & 0xFF);
            chunk.push_back(xoredIndex & 0xFF);

            chunk.push_back((xoredTotal >> 8) & 0xFF);
            chunk.push_back(xoredTotal & 0xFF);

            chunk.insert(chunk.end(), part.begin(), part.end());

            chunks.push_back(chunk);
        }
        result.chunks = chunks;

        return result;
    }

    UnpackResult verifyAndUnpack(const std::vector<uint8_t>& rawPacketBytes) {
        UnpackResult result;
        result.success = false;

        if (rawPacketBytes.size() < 8) {
            return result;
        }

        size_t headerLength = 8;

        uint8_t nonce = rawPacketBytes[0];
        uint8_t auth = rawPacketBytes[1];

        uint16_t xoredSessionId = (rawPacketBytes[2] << 8) | rawPacketBytes[3];
        uint16_t xoredIndex = (rawPacketBytes[4] << 8) | rawPacketBytes[5];
        uint16_t xoredTotal = (rawPacketBytes[6] << 8) | rawPacketBytes[7];

        uint16_t mask = deriveMask(nonce);

        uint16_t sessionId = xoredSessionId ^ mask;
        uint16_t index = xoredIndex ^ mask;
        uint16_t total = xoredTotal ^ mask;

        std::vector<uint8_t> chunk((rawPacketBytes.begin() + headerLength), rawPacketBytes.end());

        uint8_t expectedAuth = computeAuth(nonce, sessionId, index, total, chunk);

        if (!(Utils::ConstantTimeDigestCompare({ auth }, { expectedAuth }))) {
            return result;
        }

        result.success = true;
        result.index = index;
        result.sessionId = sessionId;
        result.total = total;
        result.chunkData = chunk;

        return result;
    }

    std::vector<uint16_t> checkMissingPackets(const sessionBuffer& buffer) {
        uint16_t total = buffer.totalExpected;
        std::vector<uint16_t> missingPackets;

        for (uint16_t i = 0; i < total; i++) {
            if (buffer.receivedChunks.find(i) == buffer.receivedChunks.end()) {
                missingPackets.push_back(i);
            }
        }
        return missingPackets;
    }
}