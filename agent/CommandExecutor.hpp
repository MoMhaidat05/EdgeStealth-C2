#pragma once

#include <string>

class CommandExecutor {
public:
    static std::string ExecuteCommand(const std::string& command, int timeoutSeconds = 60);

private:
    static std::string RunPlatformSpecific(const std::string& cmd);
};
