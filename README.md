# 🛡️ Endpoint Intelligence Agent

![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Status](https://img.shields.io/badge/status-production--ready-green)
![Security](https://img.shields.io/badge/security-cryptographically--signed-red)

> **Next-Generation Anomaly Detection System**
> *Behavioral Fingerprinting | Cryptographic Non-Repudiation | Continuous Learning | Ransomware Velocity Detection*

---

## 📖 Overview

The **Endpoint Intelligence Agent** is a production-grade security agent designed to detect advanced threats that bypass traditional signature-based AV. Unlike legacy systems that rely on known bad hashes, this agent uses **Unsupervised Machine Learning (Isolation Forest)** to learn the unique behavioral fingerprint of each device and **Cryptographic Attestation (Ed25519)** to ensure every alert is mathematically proven to originate from a specific device.

**Key Capabilities:**
*   **🧠 Behavioral Intelligence**: Learns "normal" behavior and detects deviations (e.g., unusual process chains, memory spikes).
*   **⚡ Ransomware Velocity Engine**: Deterministically catches high-speed encryption attacks (>50 file ops/sec) in milliseconds.
*   **🔐 Cryptographic Chain of Custody**: Every incident is hashed and linked to the previous one, creating an unbreakable audit trail.
*   **📦 Forensic Artifact Bundling**: Automatically captures process trees, network connections, and open files at the exact moment of an alert.
*   **🛡️ Self-Healing**: "Safe Mode" rollback ensures the agent survives model corruption or crashes.

---

## 🏗️ Architecture

The system is built on a modular, micro-services-like architecture within a single agent process.

```mermaid
graph TD
    subgraph "Core Agent"
        A[Event Collector] -->|Raw Events| B(Behavioral Engine)
        A -->|Raw Events| C(Velocity Engine)
        B -->|Anomalies| D{Alert Manager}
        C -->|High Velocity| D
    end
    
    subgraph "Security & Storage"
        D -->|Incidents| E[Signer (Ed25519)]
        E -->|Signed Incidents| F[(Secure Storage)]
        F -->|Encrypted State| G[Disk]
    end
    
    subgraph "Forensics & Output"
        D -->|Trigger| H[Forensic Collector]
        H -->|Artifacts| D
        D -->|JSON Logs| I[Wazuh Exporter]
        D -->|Stream| J[Dashboard]
    end
```

### Components

1.  **Behavioral Engine (`src/endpoint_agent/ml/behavioral_engine.py`)**
    *   **Algorithm**: Isolation Forest (Unsupervised).
    *   **Features**: CPU, Memory, File Ops, Network Ops.
    *   **Learning**: Continuous online learning with calibration phase.

2.  **Ransomware Velocity Engine**
    *   **Logic**: Sliding window velocity calculation.
    *   **Thresholds**: >50 ops/sec (Critical), >20 ops/sec (High).
    *   **Response**: Instant alert generation, bypassing ML latency.

3.  **Cryptographic Identity (`src/storage/key_storage.py`)**
    *   **Keys**: Ed25519 (Elliptic Curve).
    *   **Storage**: AES-256-GCM encrypted local storage (Software TPM).
    *   **Rotation**: Automated key rotation with archival.

4.  **Chain of Custody (`src/endpoint_agent/alert_manager.py`)**
    *   **Linking**: `Hash(Current_Incident + Previous_Hash)`.
    *   **Integrity**: Verifiable lineage from Genesis to current state.

---

## 🚀 Quick Start

### Prerequisites
*   Windows 10/11 or Server 2019+
*   Python 3.11+
*   Administrator Privileges

### Installation

1.  **Clone the Repository**
    ```bash
    git clone https://github.com/ASK92/Endpoint-intelligence-agent.git
    cd Endpoint-intelligence-agent
    ```

2.  **Run Deployment Script** (Windows)
    ```powershell
    .\scripts\deploy_windows.ps1
    ```
    *This will create a virtual environment, install dependencies, and set up directory structures.*

3.  **Start the Agent**
    ```cmd
    .\run_agent.bat
    ```

4.  **Launch Dashboard**
    ```cmd
    .\run_dashboard.bat
    ```
    *Access the UI at `http://localhost:8501`*

---

## 📊 Dashboard

The agent includes a comprehensive **Streamlit Dashboard** for real-time monitoring and forensic analysis.

*   **Overview**: System health, active threats, and alert metrics.
*   **Incidents**: Detailed view of alerts with "Analyze Forensics" capability.
*   **Forensics**: Visual process trees and network graphs.
*   **Compliance**: Read-only view of tamper-proof audit logs (GDPR/HIPAA).
*   **Config**: Live configuration management.

---

## 🧪 Verification

We provide a robust verification suite to ensure the agent is functioning correctly.

```bash
python verify_new_architecture.py
```

**Tests Covered:**
*   ✅ Identity Persistence
*   ✅ Behavioral Engine Calibration
*   ✅ Ransomware Simulation
*   ✅ Alert Aggregation
*   ✅ Chain of Custody Linking
*   ✅ Compliance Logging
*   ✅ Key Rotation

---

## 🤝 Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) for details on our code of conduct and the process for submitting pull requests.

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

**Built with ❤️ by ASK92**