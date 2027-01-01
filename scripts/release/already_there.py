#!/usr/bin/env python3
"""Which of these built files does the registry still lack? Used by the publish jobs, so that a re-run goes on where the last one stopped.

  python3 -I scripts/release/already_there.py REGISTRY NAME VERSION FILE...     (jsr: the folder of the checkout in place of FILE)

Prints each missing FILE, one per line; no output means all are published. A file that is published with the same content is named on
stderr and left out. Published with other content, or an answer that is neither "here" nor "not found": error, so the job stops.

npm, PyPI, RubyGems: the registry's own checksum of the file. NuGet adds its signature to the file, and cargo writes a new Cargo.lock each
time it packs, so these two are downloaded and compared file by file without that one file. JSR: its checksum of every source file.
"""
import base64
import hashlib
import io
import json
import os
import sys
import tarfile
import urllib.error
import urllib.request
import zipfile


def get(url):
    """The body, or None when the registry does not have it."""
    req = urllib.request.Request(url, headers={"User-Agent": "xdefend-release (github.com/xtarwall/xdefend)", "Cache-Control": "no-cache"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.read()
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        sys.exit(f"::error::{registry} answered {e.code} for {name} {version}")
    except OSError as e:
        sys.exit(f"::error::{registry} did not answer for {name} {version}: {e}")


def nupkg(raw):
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        return sorted((i.filename, z.read(i)) for i in z.infolist() if i.filename != ".signature.p7s")


def crate(raw):
    with tarfile.open(fileobj=io.BytesIO(raw)) as t:
        return sorted((m.name, m.type, m.linkname, t.extractfile(m).read() if m.isfile() else b"")
                      for m in t.getmembers() if m.name != f"{name}-{version}/Cargo.lock")


def jsr_same(manifest, tree):
    want = {"/jsr.json"} | {"/" + p for p in json.load(open(os.path.join(tree, "jsr.json"), encoding="utf-8"))["publish"]["include"]}
    return set(manifest) == want and all(
        hashlib.sha256(open(os.path.join(tree, p[1:]), "rb").read()).hexdigest() == i["checksum"].removeprefix("sha256-")
        for p, i in manifest.items())


def same(path):
    """None: not published. True: published with this content. False: published with other content."""
    if registry == "jsr":
        body = get(f"https://jsr.io/{name}/{version}_meta.json")
        return None if body is None else jsr_same(json.loads(body)["manifest"], path)
    raw = open(path, "rb").read()
    sha256 = hashlib.sha256(raw).hexdigest()
    if registry == "npm":
        body = get(f"https://registry.npmjs.org/{name.replace('/', '%2F')}/{version}")
        return None if body is None else json.loads(body)["dist"]["integrity"] == "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode()
    if registry == "pypi":
        body = get(f"https://pypi.org/pypi/{name}/{version}/json")
        there = {} if body is None else {u["filename"]: u["digests"]["sha256"] for u in json.loads(body)["urls"]}
        have = there.get(os.path.basename(path))
        return None if have is None else have == sha256
    if registry == "rubygems":
        body = get(f"https://rubygems.org/api/v2/rubygems/{name}/versions/{version}.json")
        return None if body is None else json.loads(body)["sha"] == sha256
    if registry == "nuget":
        n = name.lower()
        body = get(f"https://api.nuget.org/v3-flatcontainer/{n}/{version}/{n}.{version}.nupkg")
        return None if body is None else nupkg(body) == nupkg(raw)
    if registry == "crates":
        if get(f"https://crates.io/api/v1/crates/{name}/{version}") is None:
            return None
        body = get(f"https://static.crates.io/crates/{name}/{name}-{version}.crate")
        if body is None:
            sys.exit(f"::error::crates.io lists {name} {version} but does not serve its file yet; re-run in a few minutes")
        return crate(body) == crate(raw)
    sys.exit(__doc__)


if len(sys.argv) < 5:
    sys.exit(__doc__)
registry, name, version = sys.argv[1:4]
missing = []
for path in sys.argv[4:]:
    answer = same(path)
    if answer is False:
        sys.exit(f"::error::{registry} already has {name} {version} with OTHER content than {os.path.basename(path) or path}. Nothing more is published here. Find out who published it.")
    if answer:
        print(f"{registry} already has {name} {version} ({os.path.basename(path)}), same content: skipped", file=sys.stderr)
    else:
        missing.append(path)
print("\n".join(missing), end="\n" if missing else "")
