## Project Overview

This project, "Live Network Device Inventory (LiNeD-In)", is a Python-based network security platform designed for device inventory, profiling, and risk assessment. It is built with a strong emphasis on safety and ethical use, preventing accidental misuse and unauthorized scanning.

The platform is modular, with key components for:

*   **Network Discovery:** (`discovery.py`) - Safe ARP/ping scanning with Nmap integration.
*   **Device Profiling:** (`device_profiler.py`) - Multi-layered device analysis and fingerprinting.
*   **Inventory Management:** (`inventory_manager.py`) - JSON-based data persistence, advanced search, and historical change tracking.
*   **Risk Assessment:** (`risk_analyzer.py`) - 8-factor risk scoring engine with intelligent recommendations.
*   **Safety:** (`safety.py`) - Prevents public IP scanning, validates network size, and requires user confirmation.
*   **MCP API:** (`mcp_server.py`) - JSON-RPC 2.0 over WebSocket for LLM agent and automation integration.
*   **Testing:** (`test_suite.py`) - Comprehensive test suite with over 95% coverage.

## Building and Running

### Prerequisites

*   Python 3.7+
*   Administrator privileges (for ARP scanning)
*   Nmap (available from [nmap.org](https://nmap.org/download.html))

### Installation

1.  Install Python dependencies:
    ```bash
    pip install -r requirements.txt
    ```

### Running the Application

*   **Test Environment:**
    ```bash
    python test_environment.py
    ```
*   **Run Complete Demo:**
    ```bash
    python complete_demo.py
    ```
*   **Run Hackathon Demo:**
    ```bash
    python hackathon_demo.py
    ```
*   **Run Tests:**
    ```bash
    python test_suite.py
    ```
*   **Start MCP Server:**
    ```bash
    python mcp_server.py
    ```
*   **Test MCP Client:**
    ```bash
    python mcp_client.py
    ```

## Development Conventions

*   The project uses a modular architecture, with separate files for each major component.
*   The project includes a comprehensive test suite, indicating a strong emphasis on testing.
*   The project uses type hints for better IDE support and code clarity.
*   The project is well-documented, with a `README.md`, `QUICKSTART.md`, and `MCP_API_GUIDE.md`.
*   The project uses JSON for data persistence.
*   The project has a strong focus on safety and ethical use, with a dedicated `safety.py` module.
