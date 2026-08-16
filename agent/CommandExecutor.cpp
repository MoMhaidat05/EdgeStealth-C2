#include "CommandExecutor.hpp"

#include <cstdio>
#include <memory>
#include <array>
#include <future>
#include <chrono>

#ifdef _WIN32
#define POPEN _popen
#define PCLOSE _pclose
#else
#define POPEN popen
#define PCLOSE pclose
#endif

std::string CommandExecutor::ExecuteCommand(const std::string& command, int timeoutSeconds) {
    std::future<std::string> executionFuture = std::async(std::launch::async, RunPlatformSpecific, command);


    std::future_status waitStatus = executionFuture.wait_for(std::chrono::seconds(timeoutSeconds));


    if (waitStatus == std::future_status::timeout) {
        return "Command timed out after " + std::to_string(timeoutSeconds) + " seconds";
    }


    std::string commandOutput = executionFuture.get();


    if (commandOutput.empty()) {
        return " ";
    }


    return commandOutput;
}

std::string CommandExecutor::RunPlatformSpecific(const std::string& cmd) {
    std::array<char, 1024> readBuffer;


    std::string fullOutput;


    std::string shellCommand = cmd + " 2>&1";


    std::unique_ptr<FILE, decltype(&PCLOSE)> processPipe(POPEN(shellCommand.c_str(), "r"), PCLOSE);


    if (!processPipe) {
        return "Failed to start command execution";
    }


    while (fgets(readBuffer.data(), static_cast<int>(readBuffer.size()), processPipe.get()) != nullptr) {
        fullOutput += readBuffer.data();
    }


    return fullOutput;
}