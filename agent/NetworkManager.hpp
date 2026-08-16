#pragma once

#include <vector>
#include <string>
#include <cstdint>
#include <cstring>

#define NOMINMA
#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
    #pragma comment(lib, "ws2_32.lib")
    #define CLOSE_SOCKET closesocket
#else
    #include <sys/socket.h>
    #include <arpa/inet.h>
    #include <unistd.h>
    #define CLOSE_SOCKET close
#endif

class NetworkManager {
public:
    NetworkManager(const std::string& ip, uint16_t port);
    ~NetworkManager();

    NetworkManager(const NetworkManager&) = delete;
    NetworkManager& operator=(const NetworkManager&) = delete;

    bool InitializeSocket();
    void CloseSocket();

    bool Send(const std::vector<uint8_t>& data);
    std::vector<uint8_t> Receive(int timeoutMs = 1000);

private:
#ifdef _WIN32
    uintptr_t m_socket;
#else
    int m_socket;
#endif
    std::string m_serverIp;
    uint16_t m_serverPort;
};
