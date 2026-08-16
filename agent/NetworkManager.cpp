#include "NetworkManager.hpp"

NetworkManager::NetworkManager(const std::string& ip, uint16_t port) {
	m_serverIp = ip;
	m_serverPort = port;
	#ifdef _WIN32
		m_socket = INVALID_SOCKET;
	#else
		m_socket = -1;
	#endif
}

NetworkManager::~NetworkManager() {
	NetworkManager::CloseSocket();
}

bool NetworkManager::InitializeSocket() {
	#ifdef _WIN32
		WSADATA wsaData;
		if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
			return false;
		}
	#endif

	m_socket = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);

	#ifdef _WIN32
		if (m_socket == INVALID_SOCKET) return false;
	#else
		if (m_socket < 0) return false;
	#endif
	
	return true;
}

void NetworkManager::CloseSocket() {
#ifdef _WIN32
	if (m_socket != INVALID_SOCKET) {
		CLOSE_SOCKET(m_socket);
		m_socket = INVALID_SOCKET;
		WSACleanup();
	}
#else
	if (m_socket != -1) {
		CLOSE_SOCKET(m_socket);
		m_socket = -1;
	}
#endif
}

bool NetworkManager::Send(const std::vector<uint8_t>& data) {
	
	#ifdef _WIN32
		if (m_socket == INVALID_SOCKET) {
			return false;
		}
	#else
		if (m_socket < 0) {
			return false;
		}
	#endif

	sockaddr_in serverAddr;
	serverAddr.sin_family = AF_INET;
	serverAddr.sin_port = htons(m_serverPort);
	inet_pton(AF_INET, m_serverIp.c_str(), &serverAddr.sin_addr);
	
	int bytesSent = sendto(m_socket, (const char*)data.data(), data.size(), 0, (struct sockaddr*)&serverAddr, sizeof(serverAddr));

	return bytesSent > 0;
}

std::vector<uint8_t> NetworkManager::Receive(int timeoutMs) {
	#ifdef _WIN32
		if (m_socket == INVALID_SOCKET) {
			return {};
		}
	#else
		if (m_socket < 0) {
			return {};
		}
	#endif

	fd_set readFds;
	FD_ZERO(&readFds);
	FD_SET(m_socket, &readFds);

	struct timeval tv;
	tv.tv_sec = timeoutMs / 1000;
	tv.tv_usec = (timeoutMs % 1000) * 1000;

	int activity = select(static_cast<int>(m_socket + 1), &readFds, nullptr, nullptr, &tv);

	if (activity <= 0) {
		return {};
	}

	std::vector<uint8_t> buffer(65535);
	
	int bytesReceived = recvfrom(m_socket, reinterpret_cast<char*>(buffer.data()), static_cast<int>(buffer.size()), 0, nullptr, nullptr);

	if (bytesReceived > 0) {
		buffer.resize(bytesReceived);
		return buffer;
	}

	return {};
}