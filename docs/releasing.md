# Preparing a release

1. Use Go 1.27.x, Bash, `tar`, `zip` and a SHA-256 utility. Update the source version and `CHANGELOG.md` for the tag.
2. Run `go mod verify`, `go vet ./...` and `go test -race -count=1 ./...`.
3. Run `./scripts/release.sh v0.2.0`. It builds six standalone archives with MIT and dependency notices in `dist/`.
4. Run `(cd dist && sha256sum -c SHA256SUMS)` or use `shasum -a 256 -c SHA256SUMS`. Extract and run `deploydoctor version` on available target machines.
5. Push a version tag after the repository CI is green. The release workflow builds and verifies the archives and opens a draft GitHub release for review. Enable private vulnerability reporting in the repository settings.
6. Review the release notes and assets before publishing the draft. Builds are unsigned and macOS builds are not notarized.

Current platform archive names use `macos` for Go's `darwin` target and `amd64` for x64.

The release build also requires Python 3.11+ for per-binary CycloneDX 1.6 SBOMs. Each archive contains its binary digest, linked module versions and Go standard library version in `sbom.cdx.json`. The release workflow runs a pinned govulncheck version and requests GitHub artifact attestations for the staged release files. After an authorized tagged run, verify an actual downloaded archive with `gh attestation verify ARCHIVE --repo usensoz/deploydoctor` and compare its checksum. A local build creates no GitHub attestation.
