# Source and attribution

DDDA Community Server continues [Atvaark/dragons-dogma-server](https://github.com/Atvaark/dragons-dogma-server), originally a rewrite of [Atvaark/Dune.Emulator](https://github.com/Atvaark/Dune.Emulator). The upstream source base is commit `4e7a625d27b9d619bd42004a88cd10bb8e4baf9d`. The original module path is retained.

[LICENSE](LICENSE) preserves Atvaark's MIT license and copyright notice from the upstream revision published as Go module version `v0.0.0-20261221211012-648907016e6e`. Community changes include authenticated transport, the Windows Connector, reward persistence and validation, diagnostics, deployment tooling and tests. The initial source snapshot corresponds to Gateway `934e03c` from the private development repository, with public-facing documentation and synthetic test inputs.

Dependencies referenced in `go.mod` and `go.sum` have their own licenses. Dragon's Dogma: Dark Arisen and GOG are identified for compatibility. Game executables, saves, and assets are not included.
