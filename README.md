# DDDA Community Server

An experimental community Gateway and Windows Connector for restoring pawn reward exchanges in the GOG edition of Dragon’s Dogma: Dark Arisen. The Gateway stores reward references. In-game delivery also depends on the original game and GOG Galaxy.

**[Download Windows Connector (64-bit)](https://github.com/DrunkChinchilla/DDDA-Community-Server/releases/download/community-v0.5.0-beta.2/DDDA-Connector-community-v0.5.0-beta.2-windows-amd64.zip)** · [Release notes](https://github.com/DrunkChinchilla/DDDA-Community-Server/releases/tag/community-v0.5.0-beta.2) · [SHA-256 checksums](https://github.com/DrunkChinchilla/DDDA-Community-Server/releases/download/community-v0.5.0-beta.2/SHA256SUMS)

The beta EXE is unsigned. Connecting requires a free individual access key from your Gateway operator.

A closed beta demonstrated gifts in both directions between two unmodified GOG copies. Other reward types and longer sessions still need player testing. Access to an operator's Gateway is by individual invitation. See the [Connector guide](CONNECTOR_USER_GUIDE.md) and [deployment guide](deploy/README.md).

## Build and test

Use the Go version in `go.mod`. Run from the repository root in PowerShell.

```powershell
go test ./...
go test -tags 'diagnostics research' ./...
go vet -tags 'diagnostics research' ./...
go build -trimpath -tags diagnostics -o bin/gateway.exe .
go build -trimpath -ldflags '-H=windowsgui' -o bin/DDDA-Connector.exe ./tools/ddda-connector
```

For a Linux Gateway build from a POSIX shell:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -tags diagnostics -o bin/gateway .
```

The tests use disposable local data, including synthetic protocol fixtures. Retain the checked-in dependency versions in `go.mod` and `go.sum` for builds.

See [LICENSE](LICENSE) and [NOTICE](NOTICE.md) for attribution and dependency information.
