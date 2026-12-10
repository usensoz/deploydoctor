#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

version=${1:-v0.1.0}
if [[ ! "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "Expected a version such as v0.1.0" >&2
  exit 2
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
out="$work/out"
stage="$work/stage"
mkdir -p "$out" "$stage"

targets=(windows/amd64 windows/arm64 linux/amd64 linux/arm64 darwin/amd64 darwin/arm64)
flags="-s -w -X main.version=${version#v}"
export CGO_ENABLED=0 GOTELEMETRY=off
# Collect notices for the module graph once and include them with each binary.
go mod download
go list -m -f '{{.Path}}|{{.Version}}|{{.Dir}}' all > "$work/modules"
{
  printf 'DeployDoctor third-party notices\n\nGo standard library\n\n'
  cat "$(go env GOROOT)/LICENSE" "$(go env GOROOT)/PATENTS"
  while IFS='|' read -r module module_version dir; do
    [[ -n "$module_version" && -d "$dir" ]] || continue
    printf '\n\n%s %s\n' "$module" "$module_version"
    for notice in "$dir"/LICENSE* "$dir"/COPYING* "$dir"/NOTICE* "$dir"/PATENTS*; do
      [[ -f "$notice" ]] || continue
      printf '\n%s\n\n' "$(basename "$notice")"
      cat "$notice"
    done
  done < "$work/modules"
} > "$stage/THIRD_PARTY_NOTICES.txt"
cp LICENSE "$stage/"

build_target() {
  local target=$1 os=${1%/*} arch=${1#*/} display extension binary destination
  display=$os
  [[ "$os" != darwin ]] || display=macos
  [[ "$os" != windows ]] || extension=.exe
  binary="deploydoctor${extension:-}"
  destination="$work/${target/\//-}"
  mkdir -p "$destination"
  cp "$stage/"* "$destination/"
  GOOS="$os" GOARCH="$arch" go build -trimpath -buildvcs=false -ldflags "$flags" -o "$destination/$binary" ./cmd/deploydoctor
  python3 scripts/sbom.py "$destination/$binary" "$target" "$version" "$destination/sbom.cdx.json"
  local archive="deploydoctor-${version}-${display}-${arch}"
  if [[ "$os" == windows ]]; then
    (cd "$destination" && zip -q "$out/$archive.zip" "$binary" LICENSE THIRD_PARTY_NOTICES.txt sbom.cdx.json)
  else
    tar -C "$destination" -czf "$out/$archive.tar.gz" "$binary" LICENSE THIRD_PARTY_NOTICES.txt sbom.cdx.json
  fi
}
# Build no more than two targets simultaneously.
for ((index=0; index<${#targets[@]}; index+=2)); do
  build_target "${targets[index]}" &
  first=$!
  build_target "${targets[index+1]}" &
  second=$!
  failed=0
  wait "$first" || failed=1
  wait "$second" || failed=1
  [[ "$failed" -eq 0 ]] || exit 1
done

(
  cd "$out"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum ./*.tar.gz ./*.zip | sed 's@  \./@  @' > SHA256SUMS
  else
    shasum -a 256 ./*.tar.gz ./*.zip | sed 's@  \./@  @' > SHA256SUMS
  fi
)
mkdir -p dist
cp "$out/"* dist/
printf 'Built six archives for %s in dist/\n' "$version"
