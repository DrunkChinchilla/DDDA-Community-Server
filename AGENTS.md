# DDDA Community Server

- Start with README.md and deploy/README.md. Use the Go version in go.mod. Run the standard and tagged tests and tagged vet from a clean checkout.
- Use only temporary synthetic data in tests. Keep live databases, credentials, TLS key material and logs outside the source tree.
- Preserve TLS checks, participant binding, key revocation, reward integrity and the single-writer rule. Coordinate changes to the game protocol and storage with the project owner.
- Keep one task per branch or worktree. Check Git status and preserve other contributors' work. Publishing, deployment, and changes to live data require the owner's approval.
