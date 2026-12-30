# Community Gateway deployment

The bundled [Phase 5B scripts](phase5b/) target Ubuntu 24.04 on amd64. Use a staging host for the initial check. The installer refuses existing installations. Keep the game port 12501 on the player's loopback. Provision the Gateway TLS certificate for the hostname used by players and verify native game TLS with an original client.

1. Provision the dedicated service account and group `ddda5a`. Create protected configuration directories `/etc/ddda5a` and `/var/lib/ddda5a/pair01`. The service needs to read its configuration and certificates. The service account should own the participant files so later CLI updates publish private, readable files.
2. In `/etc/ddda5a/azure.env`, set `DDDA_BIND_IP` to an assigned private IPv4 address, or `127.0.0.1` for a local check. Set `DDDA_TLS_NAME` to the certificate hostname. Provision `gateway.crt`, `gateway.key`, `native.crt` and `native.key` in that directory. Use separate Gateway and native TLS key pairs.
3. Build the Linux `gateway` with the diagnostics tag and stage it with the Phase 5B files. In the staging directory, create `SHA256SUMS` with `sha256sum gateway install.sh start.sh backup.sh community.json.in ddda-community.service timeline.py > SHA256SUMS`. Verify those files before running the installer as root. The unit stays inactive after installation.
4. Use the installed binary as the service user to add a verified participant and issue an individual key. Publish metadata in `/var/lib/ddda5a/pair01`. Check the launcher with the service's environment before starting the unit. Restrict access to the configured Gateway listener on port 14443.

Use `gateway participants id --gogUserId <decimal-id>` to obtain the expected wire ID. Enroll with `gateway participants add --file participants.json --transport access-key-gateway --participant <label> --gogUserId <decimal-id> --expectedWireId <wire-id>`. Issue with `gateway keys issue --file access-keys.json --participants participants.json --participant <label>`. Deliver the plaintext output through a private channel. The `keys rotate` and `keys revoke` subcommands manage existing keys. In this version, stop the service before changing the roster.

## Backup and recovery

Stop the service before taking a checkpoint. Run `/opt/ddda5b/backup.sh` as `ddda5a`; it verifies the saved database and writes a checksum. Keep separate protected copies of the running configuration, registry, key verifier file and TLS materials. For recovery, use `gateway storage verify` on a trusted checkpoint and `gateway storage restore` to write a new database file. Review the keys and configuration before starting the recovered service. Keep a single database writer and retain the current database until recovery is verified.
