# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **RESILEX Cyber Patrol** (`resilex-cyber-patrol`), please report it responsibly rather than opening a public GitHub issue.

- **Contact:** [rohiithsaravanakumar@gmail.com](mailto:rohiithsaravanakumar@gmail.com)
- **Repository:** `https://github.com/rohith45637/resilex-cyber-patrol`

Please include:
1. A clear description of the vulnerability and affected file(s) or endpoint(s).
2. Steps to reproduce or a minimal proof of concept.
3. Potential impact and any suggested remediation.

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Operational Security Principles

- **Local-First & Passive:** RESILEX is designed for localhost execution (`127.0.0.1`), local LLM inference via Ollama, and passive website inspection without form submission or credential entry.
- **Secrets Hygiene:** Never commit `.env` files, session signing keys (`SECRET_KEY`), or optional external feed keys (`URLHAUS_AUTH_KEY`). Use `.env.example` as a template and replace placeholder values before local deployment.
- **Notice Templates:** Draft Section 79(3)(b) templates contain legal placeholders and require authorised officer and legal review before external use.
