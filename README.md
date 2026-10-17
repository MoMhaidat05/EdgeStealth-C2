<div align="center">

# EdgeStealth-C2

**A research-grade Command and Control proof of concept for _Stealth at The Edge_**

[![Research](https://img.shields.io/badge/Research-PoC-blue.svg)](#overview)
[![Build](https://img.shields.io/badge/Build-GNU%20Make-informational.svg)](#installation--setup)
[![IEEE](https://img.shields.io/badge/IEEE-Accepted-00629B.svg)](#academic-citation)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](https://www.python.org/)
[![C++](https://img.shields.io/badge/C%2B%2B-17-00599C.svg)](https://isocpp.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)

</div>

---

## Table of Contents

- [Overview](#overview)
- [Research Context](#research-context)
- [Features](#features)
- [Architecture](#architecture)
- [Repository Structure](#repository-structure)
- [Installation & Setup](#installation--setup)
- [Usage](#usage)
- [Academic Citation](#academic-citation)
- [Responsible Disclosure & Ethics](#responsible-disclosure--ethics)
- [License](#license)
- [Contributing](#contributing)

## Overview

**EdgeStealth-C2** is a Command and Control (C2) framework developed as a proof of concept for the academic research paper **"Stealth at The Edge"**. The project demonstrates how edge-computing, CDN-adjacent, and DNS-like communication patterns, including Cloudflare-style edge delivery concepts, can be studied as stealth transport mechanisms. Its design is comparable in spirit to research tools such as `dnscat2`, but tailored to the experimental findings and threat model of the associated paper.

The framework is intended to support controlled cybersecurity research, defensive validation, academic reproducibility, and authorized penetration testing in isolated laboratory environments.

## Research Context

This implementation accompanies research accepted for publication at:

- **IEEE Jordan Student Paper Contest 2026**
- **IEEE AEECT 2026**

The tool exists to make the research artifacts transparent, reproducible, and reviewable by the academic and security communities. It should be treated as a controlled experimental framework, not as an operational intrusion tool.

## Features

- **DNS-style covert transport:** Encodes fragmented payloads into domain-name-like query traffic.
- **Edge stealth research model:** Designed to evaluate stealth patterns associated with edge and resolver-mediated communication paths.
- **Python controller:** Interactive operator-side controller with session tracking and command dispatch.
- **C++ agent:** Lightweight endpoint component using UDP-based DNS packet construction and polling.
- **Authenticated fragmentation:** Splits messages into authenticated chunks with per-packet metadata masking.
- **Session establishment:** Uses elliptic-curve key exchange primitives for session setup.
- **Symmetric encryption:** Protects command and response payloads with AES-GCM-derived message keys.
- **Compression support:** Compresses command output before encrypted transfer.
- **Resend handling:** Requests missing fragments to improve reliability over lossy transport.
- **Interactive session management:** Supports listing sessions and switching between active sessions from the controller console.

## Architecture

At a high level, EdgeStealth-C2 is composed of two main components:

1. **Controller (`controller/`)**  
   A Python-based listener and interactive console. It receives DNS-like UDP queries, reassembles fragmented messages, performs cryptographic session handling, queues encrypted responses, and exposes an operator console.

2. **Agent (`agent/`)**  
   A C++ endpoint component. It builds DNS-style query packets, initiates session establishment, polls for controller responses, executes received commands in the authorized lab environment, and returns encrypted output.

The current default transport target is:

```text
Controller bind address: 0.0.0.0
Controller UDP port:    53
Agent default server:   127.0.0.1:53
```

## Repository Structure

```text
.
+-- Makefile               # Cross-platform GNU Make build for the C++ agent
+-- agent/                 # C++ agent implementation
|   +-- AgentCore.*           # Agent lifecycle, polling, handshake, command handling
|   +-- CryptoCore.*          # Cryptographic routines
|   +-- DnsBuilder.*          # DNS-style packet construction
|   +-- Fragmentation.*       # Fragmentation and resend support
|   +-- NetworkManager.*      # UDP socket transport
|   +-- main.cpp              # Agent entry point
+-- controller/               # Python controller implementation
    +-- core.py               # Controller entry point and listener
    +-- console.py            # Interactive controller console
    +-- crypto.py             # ECC handshake and AES-GCM helpers
    +-- message_fragmentation.py
    +-- protocol.py
    +-- requirements.txt
```

## Installation & Setup

> Use this project only inside an isolated, owned, and explicitly authorized research environment.

### 1. Clone the Repository

```bash
git clone https://github.com/MoMhaidat05/EdgeStealth-C2.git
cd EdgeStealth-C2
```

### 2. Prepare the Python Controller

```bash
cd controller
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Generate the controller key pair:

```bash
python core.py --generate-keys
```

This creates:

```text
private_key.pem
public_key.pem
```

Keep `private_key.pem` local to the controller environment. Copy the generated public key into the C++ agent configuration before building or deploying the agent in a lab.

### 3. Configure the Agent

Edit `agent/AgentCore.hpp` and update the following defaults for your authorized test environment:

```cpp
static const inline std::string DEFAULT_ATTACKER_PUBKEY = "...";
static const inline std::string DEFAULT_SERVER_IP = "127.0.0.1";
static constexpr uint16_t DEFAULT_SERVER_PORT = 53;
```

### 4. Build the C++ Agent

The repository includes a root `Makefile` for building the C++ agent with GNU Make. This is suitable for Linux, macOS, and Windows environments that use MinGW/MSYS2/Git Bash. For larger cross-platform C++ applications, the community standard is often `CMake`; for this research artifact, a Makefile keeps the build simple and transparent.

```bash
make
```

The compiled binary is written to:

```text
build/agent
```

Useful build commands:

```bash
make print-config
make clean
make CXX=clang++
make CPPFLAGS="-I/path/to/cryptopp/include" LDFLAGS="-L/path/to/cryptopp/lib"
```

If your local source directory is named differently, override `AGENT_DIR`:

```bash
make AGENT_DIR=agent
```

Install the native Crypto++ dependency before building:

```bash
# Debian/Ubuntu
sudo apt install libcrypto++-dev

# macOS with Homebrew
brew install cryptopp

# Windows
# Install MSYS2/MinGW and the Crypto++ package for your selected toolchain.
```

## Usage

### Start the Controller

From the `controller/` directory:

```bash
source .venv/bin/activate
python core.py
```

The controller starts a DNS-style UDP listener on port `53` and waits for agent registration.

### Start the Agent

From the repository root, inside your authorized lab environment:

```bash
./build/agent
```

### Controller Console Commands

After an agent registers and completes the session setup, the controller exposes an interactive prompt:

```text
EdgeStealth-C2 <session> >
```

Supported console commands include:

```text
sessions              List registered sessions
list                  Alias for sessions
use <ip>:<port>       Switch the active session
exit                  Exit the controller
quit                  Exit the controller
```

Example session flow:

```text
EdgeStealth-C2 127.0.0.1:49152 > sessions
EdgeStealth-C2 127.0.0.1:49152 > use 127.0.0.1:49152
EdgeStealth-C2 127.0.0.1:49152 > whoami
```

Only run commands against systems you own or have explicit written authorization to test.

## Academic Citation

If you use EdgeStealth-C2 in academic work, evaluations, derivative research, or comparative analysis, please cite both the tool and the associated IEEE paper.

### Plain-Text Citation

```text
M. A. Musa and I. Altaharwa, "Stealth at the Edge: A High-Throughput, ML-Resistant DNS Covert Channel via Direct UDP and Algorithmic Phonotactics," 2026 IEEE Jordan Conference on Applied Electrical Engineering and Computing Technologies (AEECT), Amman, Jordan, 2026, pp. 291-296, doi: 10.1109/AEECT69724.2026.11657883. keywords: {Tunneling;Labeling;Modeling;Encoding;Payloads;Printing;Information rates;Throughput;Poles and zeros;Tagging;DNS Tunneling;Covert Channels;Network Security;Direct UDP;Algorithmic Steganography;Machine Learning Evasion},
```

### BibTeX Placeholder

```bibtex
@INPROCEEDINGS{11657883,
  author={Al Musa, Mohammad and Altaharwa, Ismail},
  booktitle={2026 IEEE Jordan Conference on Applied Electrical Engineering and Computing Technologies (AEECT)}, 
  title={Stealth at the Edge: A High-Throughput, ML-Resistant DNS Covert Channel via Direct UDP and Algorithmic Phonotactics}, 
  year={2026},
  volume={},
  number={},
  pages={291-296},
  keywords={Tunneling;Labeling;Modeling;Encoding;Payloads;Printing;Information rates;Throughput;Poles and zeros;Tagging;DNS Tunneling;Covert Channels;Network Security;Direct UDP;Algorithmic Steganography;Machine Learning Evasion},
  doi={10.1109/AEECT69724.2026.11657883}}



@software{edgeStealthC2Artifact2026,
  author  = {Al Musa, Mohammad and Altaharwa, Ismail},
  title   = {EdgeStealth-C2: A Research Proof-of-Concept for Stealth at The Edge},
  year    = {2026},
  url     = {https://github.com/MoMhaidat05/EdgeStealth-C2},
  note    = {Academic research artifact}
}
```

## Responsible Disclosure & Ethics

**EdgeStealth-C2 is strictly limited to academic research, defensive security evaluation, authorized penetration testing, and educational use.**

You may not use this project to access, control, disrupt, monitor, or exfiltrate data from systems, networks, accounts, or infrastructure without explicit written authorization. Unauthorized use of C2 tooling may violate criminal law, civil law, institutional policy, employment agreements, and network acceptable-use rules.

By using this repository, you agree that:

- You will operate it only in environments you own or are explicitly authorized to test.
- You will not deploy it against third-party systems or public networks without written permission.
- You will not use it for malware operations, unauthorized persistence, evasion, data theft, surveillance, or disruption.
- You are solely responsible for complying with all applicable laws, regulations, and institutional requirements.

The author and contributors are not responsible for misuse, damage, legal consequences, or policy violations arising from this software.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

This permissive license allows for academic and commercial use, modification, and distribution, provided that the original authors are credited.

## Contributing

Contributions are welcome when they improve research reproducibility, documentation quality, defensive evaluation, portability, or code clarity.

Suggested contribution workflow:

1. Open an issue describing the proposed change and its research or defensive value.
2. Keep pull requests focused and technically justified.
3. Avoid adding functionality that expands misuse potential without a clear academic or defensive purpose.
4. Include testing notes, build environment details, and reproduction steps.
5. Follow responsible disclosure practices for security-relevant findings.

Potential areas for contribution:

- Build system support with `CMake`.
- Reproducible lab deployment instructions.
- Architecture diagrams and protocol documentation.
- Unit tests for fragmentation, encoding, and cryptographic message handling.
- Defensive detection notes for blue-team validation.
