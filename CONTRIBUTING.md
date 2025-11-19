# Contributing to Endpoint Intelligence Agent

Thank you for your interest in contributing to the Endpoint Intelligence Agent! We welcome contributions from the community to help make this the most advanced open-source anomaly detection system.

## Code of Conduct
Please be respectful and inclusive in all interactions.

## How to Contribute

1.  **Fork the Repository**: Click the "Fork" button on the top right of the repository page.
2.  **Clone your Fork**: `git clone https://github.com/YOUR_USERNAME/Endpoint-intelligence-agent.git`
3.  **Create a Branch**: `git checkout -b feature/amazing-feature`
4.  **Make Changes**: Implement your feature or fix.
5.  **Run Tests**: Ensure all tests pass using `python verify_new_architecture.py` and `pytest`.
6.  **Commit Changes**: `git commit -m "Add amazing feature"`
7.  **Push to Branch**: `git push origin feature/amazing-feature`
8.  **Open a Pull Request**: Submit your PR for review.

## Development Setup

1.  Install Python 3.11+.
2.  Create a virtual environment: `python -m venv .venv`
3.  Activate it: `.venv\Scripts\activate` (Windows) or `source .venv/bin/activate` (Linux/Mac)
4.  Install dependencies: `pip install -r requirements.txt`
5.  Run the verification suite: `python verify_new_architecture.py`

## Coding Standards

*   **Type Hinting**: All functions must have type hints.
*   **Docstrings**: All classes and functions must have docstrings explaining their purpose, arguments, and return values.
*   **Testing**: New features must include verification tests.
*   **Security**: Never commit secrets or private keys. Use `config.yaml` for configuration.

## Reporting Issues
Please use the GitHub Issues tab to report bugs or request features. Provide as much detail as possible, including logs and reproduction steps.
