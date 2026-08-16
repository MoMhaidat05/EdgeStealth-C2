# EdgeStealth-C2 agent build file.
#
# Cross-platform note:
# - Linux/macOS: use GNU Make with g++ or clang++.
# - Windows: use GNU Make with MinGW/MSYS2/Git Bash and a Crypto++ install.
# - Override variables as needed, for example:
#     make CXX=clang++ AGENT_DIR=agent
#     make CPPFLAGS="-I/opt/homebrew/include" LDFLAGS="-L/opt/homebrew/lib"

CXX ?= g++

AGENT_DIR ?= agent
BUILD_DIR ?= build
TARGET_NAME ?= agent

ifeq ($(strip $(AGENT_DIR)),)
$(error Could not find agent source directory. Set AGENT_DIR=agent)
endif

EXEEXT :=
THREAD_FLAGS := -pthread
PLATFORM_LIBS :=

ifeq ($(OS),Windows_NT)
EXEEXT := .exe
THREAD_FLAGS :=
PLATFORM_LIBS := -lws2_32
endif

TARGET := $(BUILD_DIR)/$(TARGET_NAME)$(EXEEXT)

SOURCES := \
	$(AGENT_DIR)/main.cpp \
	$(AGENT_DIR)/AgentCore.cpp \
	$(AGENT_DIR)/CommandExecutor.cpp \
	$(AGENT_DIR)/CompressionEngine.cpp \
	$(AGENT_DIR)/CryptoCore.cpp \
	$(AGENT_DIR)/CvcCodec.cpp \
	$(AGENT_DIR)/DnsBuilder.cpp \
	$(AGENT_DIR)/Fragmentation.cpp \
	$(AGENT_DIR)/NetworkManager.cpp \
	$(AGENT_DIR)/Utils.cpp

OBJECTS := $(patsubst $(AGENT_DIR)/%.cpp,$(BUILD_DIR)/%.o,$(SOURCES))
DEPS := $(OBJECTS:.o=.d)

CPPFLAGS ?=
CXXSTD ?= -std=c++17
CXXFLAGS ?= -O2 -Wall -Wextra
LDFLAGS ?=
LDLIBS ?= -lcryptopp

.PHONY: all agent clean run print-config help

all: $(TARGET)

agent: $(TARGET)

$(TARGET): $(OBJECTS)
	$(CXX) $(THREAD_FLAGS) $(LDFLAGS) $^ $(LDLIBS) $(PLATFORM_LIBS) -o $@

$(BUILD_DIR)/%.o: $(AGENT_DIR)/%.cpp | $(BUILD_DIR)
	$(CXX) $(CPPFLAGS) $(CXXSTD) $(CXXFLAGS) $(THREAD_FLAGS) -MMD -MP -c $< -o $@

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

run: $(TARGET)
	./$(TARGET)

print-config:
	@echo "CXX=$(CXX)"
	@echo "AGENT_DIR=$(AGENT_DIR)"
	@echo "BUILD_DIR=$(BUILD_DIR)"
	@echo "TARGET=$(TARGET)"
	@echo "CPPFLAGS=$(CPPFLAGS)"
	@echo "CXXSTD=$(CXXSTD)"
	@echo "CXXFLAGS=$(CXXFLAGS)"
	@echo "LDFLAGS=$(LDFLAGS)"
	@echo "LDLIBS=$(LDLIBS)"
	@echo "PLATFORM_LIBS=$(PLATFORM_LIBS)"

help:
	@echo "Targets:"
	@echo "  make              Build the C++ agent"
	@echo "  make run          Build and run the agent"
	@echo "  make clean        Remove build artifacts"
	@echo "  make print-config Show detected build settings"
	@echo ""
	@echo "Useful overrides:"
	@echo "  make CXX=clang++"
	@echo "  make AGENT_DIR=agent"
	@echo "  make CPPFLAGS='-I/path/to/cryptopp/include' LDFLAGS='-L/path/to/cryptopp/lib'"

clean:
	rm -rf $(BUILD_DIR)

-include $(DEPS)
