# Security Policy

Remox is under active development and does not yet provide a formal security guarantee for production environments. If you discover a vulnerability, please use GitHub's **Report a vulnerability** private reporting option in the repository Security tab.

Please do not include real passwords, private keys, tokens, or raw production terminal logs in reports. Include the version or commit hash, minimal reproduction steps, impact, and synthetic test data if needed.

Please do not disclose vulnerability details in public issues before a fix or advisory is coordinated.

SSH host keys, RealVNC server fingerprints, and RDP certificates should always be verified through a trusted out-of-band channel before trusting. Note that Telnet traffic is unencrypted and optional terminal session logging records plaintext terminal output.
