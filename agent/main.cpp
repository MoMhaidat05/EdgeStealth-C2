#include <exception>
#include "AgentCore.hpp"

int main() {
    AgentConfig config;
    config.serverIp = AgentCore::DEFAULT_SERVER_IP;
    config.serverPort = AgentCore::DEFAULT_SERVER_PORT;
    config.attackerPublicKeyStr = AgentCore::DEFAULT_ATTACKER_PUBKEY;
    config.chunkSize = AgentCore::DEFAULT_CHUNK_SIZE;

    config.pollIntervalIdle = AgentCore::DEFAULT_POLL_INTERVAL_IDLE;
    config.pollIntervalFast = AgentCore::DEFAULT_POLL_INTERVAL_FAST;
    config.heartbeatInterval = AgentCore::DEFAULT_HEARTBEAT_INTERVAL;

    config.maxAckRetries = AgentCore::MAX_ACK_RETRIES_LIMIT;
    config.maxHsRetries = AgentCore::MAX_HS_RETRIES_LIMIT;

    try {
        AgentCore agent(config);
        agent.Run();
    }
    catch (...) {
        return 1;
    }

    return 0;
}