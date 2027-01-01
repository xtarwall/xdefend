#!/usr/bin/env bash
# Build the packages that scripts/release/plan.py lists (on stdin) into the folder $1, one folder per registry, and compare each with
# the commit (check_package.py). JSR takes the source files themselves and crates.io packs in the publish job, so neither
# is built here. Nothing is published. Needs: npm, python3 with `build` and setuptools, gem, dotnet.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; cd "$here/../.."
out="$1"; mkdir -p "$out"; out="$(cd "$out" && pwd)"
check() { python3 -I scripts/release/check_package.py --tree "$1" --name "$2" --version "$3" "${@:4}"; }
while IFS=$'\t' read -r registry name version folder; do
  mkdir -p "$out/$registry"; to="$out/$registry"
  case "$registry" in
    npm)
      (cd "$folder" && npm pack --silent --ignore-scripts --pack-destination "$to" </dev/null)
      file="${name#@}"; check "$folder" "$name" "$version" "$to/${file/\//-}-$version.tgz" ;;
    pypi)
      python3 -m build --no-isolation --outdir "$to" "$folder" </dev/null >/dev/null
      for f in "$to/${name//-/_}-$version-py3-none-any.whl" "$to/${name//-/_}-$version.tar.gz"; do check "$folder" "$name" "$version" "$f"; done ;;
    rubygems)
      (cd "$folder" && gem build "$name.gemspec" --output "$to/$name-$version.gem" </dev/null)
      check "$folder" "$name" "$version" "$to/$name-$version.gem" ;;
    nuget)
      dotnet pack "$folder/$name.csproj" -c Release -o "$to" </dev/null
      check dotnet "$name" "$version" --built "lib/net[0-9.]+/${name//./\\.}\.(dll|xml)" "$to/$name.$version.nupkg" ;;
    jsr|crates) rmdir "$to" ;;
    *) echo "::error::unknown registry $registry"; exit 1 ;;
  esac
done
git diff --exit-code
