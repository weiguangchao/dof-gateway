# dof-gateway

## Releases

1. Ensure `make lint`, `make test`, `make build-linux`, and `node --test tests/release-notes.test.mjs` pass on `main`.
2. Push a `vX.Y.Z` tag on a commit on `main`. The `Release` workflow verifies the tag is on `origin/main`, builds `dof-gateway-vX.Y.Z-linux-amd64.tar.gz` (containing `Gateway`, `GateRestart`, `GateStop`, and `Config.example.json`, without `Config.json` or `*.pem`) and `SHA256SUMS`, generates release notes, and publishes to GitHub Releases.
