#!/usr/bin/env python3
"""Which packages does this release carry? Prints one line per package: registry, name, version, folder (tab separated).

  python3 -I scripts/release/plan.py             every package (pull requests, local trials; no network)
  python3 -I scripts/release/plan.py --tag vX.Y.Z   only versions their registry does not have yet

With --tag every core package must carry the tag's version or a version that is already published (docs/RELEASE-RUNBOOK.md,
section 1, step 3: a registry a release does not touch keeps its last version). The Rust crates and the console plug-ins have their
own version lines. The core always comes before its console. Maven Central, Packagist and Go are not published from here.
"""
import json
import os
import re
import sys
import tomllib
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))


def text(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        return f.read()


def find(path, pattern):
    return re.search(pattern, text(path)).group(1)


def toml(path, table):
    return tomllib.loads(text(path))[table]["version"]


RUBY = r'(?m)^\s*VERSION = "([^"]+)"'
NET = r"<Version>([^<]+)</Version>"
SRC = "dotnet/src/Xtarwall.XDefend"
PACKAGES = [  # registry, name, version, folder, follows the tag
    ("npm", "@xtarwall/xdefend", json.loads(text("package.json"))["version"], ".", True),
    ("npm", "@xtarwall/xdefend-console", json.loads(text("console/package.json"))["version"], "console", False),
    ("jsr", "@xtarwall/xdefend", json.loads(text("jsr.json"))["version"], ".", True),
    ("pypi", "xdefend", toml("python/pyproject.toml", "project"), "python", True),
    ("pypi", "xdefend-console", toml("python/console/pyproject.toml", "project"), "python/console", False),
    ("rubygems", "xdefend", find("ruby/lib/xdefend/version.rb", RUBY), "ruby", True),
    ("rubygems", "xdefend-console", find("ruby/console/lib/xdefend/console/version.rb", RUBY), "ruby/console", False),
    ("nuget", "Xtarwall.XDefend", find(SRC + "/Xtarwall.XDefend.csproj", NET), SRC, True),
    ("nuget", "Xtarwall.XDefend.Console", find(SRC + ".Console/Xtarwall.XDefend.Console.csproj", NET), SRC + ".Console", False),
    ("crates", "xdefend", toml("rust/Cargo.toml", "package"), "rust", False),
    ("crates", "xdefend-console", toml("rust/console/Cargo.toml", "package"), "rust/console", False),
]
URL = {
    "npm": lambda n, v: f"https://registry.npmjs.org/{n.replace('/', '%2F')}/{v}",
    "jsr": lambda n, v: f"https://jsr.io/{n}/{v}_meta.json",
    "pypi": lambda n, v: f"https://pypi.org/pypi/{n}/{v}/json",
    "rubygems": lambda n, v: f"https://rubygems.org/api/v2/rubygems/{n}/versions/{v}.json",
    "nuget": lambda n, v: f"https://api.nuget.org/v3-flatcontainer/{n.lower()}/{v}/{n.lower()}.nuspec",
    "crates": lambda n, v: f"https://crates.io/api/v1/crates/{n}/{v}",
}


def published(registry, name, version):
    req = urllib.request.Request(URL[registry](name, version), headers={"User-Agent": "xdefend-release (github.com/xtarwall/xdefend)"})
    try:
        with urllib.request.urlopen(req, timeout=30):
            return True
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return False
        sys.exit(f"::error::{registry} answered {e.code} for {name} {version}")


tag = None
if sys.argv[1:]:
    if len(sys.argv) != 3 or sys.argv[1] != "--tag" or not re.fullmatch(r"v\d+\.\d+\.\d+", sys.argv[2]):
        sys.exit(__doc__)
    tag = sys.argv[2][1:]
    if PACKAGES[0][2] != tag:
        sys.exit(f"::error::tag v{tag} does not match package.json {PACKAGES[0][2]}")
for registry, name, version, folder, follows in PACKAGES:
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        sys.exit(f"::error::{registry} {name}: {version} is not x.y.z")
    if tag:
        if published(registry, name, version):
            print(f"{registry} already has {name} {version}", file=sys.stderr)
            continue
        if follows and version != tag:
            sys.exit(f"::error::{registry} {name} is {version}: not the tag's version and not published either")
    print(registry, name, version, folder, sep="\t")
