#!/usr/bin/env python3
"""Compare a built package with the commit it is released from. Standard library only; nothing in the package is run.

  python3 -I scripts/release/check_package.py --tree DIR --name NAME --version X.Y.Z [--commit REF] [--built REGEX] FILE

Every file inside FILE (.tgz from npm, .whl, .tar.gz, .gem, .nupkg, .crate) must be byte for byte the file that git holds
at DIR/<same path> in that commit. The exceptions are the files the package format itself writes (its metadata) and paths
that match --built (compiled output). Name and version inside the package must be the ones given.
"""
import argparse
import gzip
import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
import zipfile

ap = argparse.ArgumentParser()
ap.add_argument("--tree", required=True)
ap.add_argument("--name", required=True)
ap.add_argument("--version", required=True)
ap.add_argument("--commit", default="HEAD")
ap.add_argument("--built")
ap.add_argument("file")
a = ap.parse_args()


def die(msg):
    sys.exit(f"::error::{a.file}: {msg}")


def tar_files(raw):
    out = {}
    with tarfile.open(fileobj=io.BytesIO(raw)) as t:
        for m in t.getmembers():
            if m.isdir():
                continue
            if not m.isfile():
                die(f"{m.name} is not a plain file")
            if m.name in out:
                die(f"{m.name} is in the package twice")
            out[m.name] = t.extractfile(m).read()
    return out


def zip_files(raw):
    out = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        for i in z.infolist():
            if i.is_dir():
                continue
            if i.filename in out:
                die(f"{i.filename} is in the package twice")
            out[i.filename] = z.read(i)
    return out


def strip_top(files):
    tops = {n.split("/", 1)[0] for n in files}
    if len(tops) != 1 or any("/" not in n for n in files):
        die(f"expected one top folder, found {sorted(tops)}")
    return {n.split("/", 1)[1]: b for n, b in files.items()}


def field(text, pattern):
    m = re.search(pattern, text, re.M)
    return m.group(1).strip() if m else None


commit = subprocess.run(["git", "rev-parse", "--verify", a.commit + "^{commit}"], check=True, capture_output=True, text=True).stdout.strip()
raw = open(a.file, "rb").read()
rename = {}  # path in the package -> path in the tree
written = None  # files the package format writes

if a.file.endswith(".tgz"):
    files = strip_top(tar_files(raw))
    meta = json.loads(files["package.json"])
    got = (meta["name"], meta["version"])
elif a.file.endswith(".whl"):
    files = zip_files(raw)
    info = next(n for n in files if n.endswith(".dist-info/METADATA")).rsplit("/", 1)[0]
    text = files[info + "/METADATA"].decode()
    got = (field(text, r"^Name: (.+)$"), field(text, r"^Version: (.+)$"))
    written = re.escape(info) + r"/(METADATA|WHEEL|RECORD|top_level\.txt|entry_points\.txt)"
    rename = {n: n.split("/licenses/", 1)[1] for n in files if n.startswith(info + "/licenses/")}
elif a.file.endswith(".tar.gz"):
    files = strip_top(tar_files(raw))
    text = files["PKG-INFO"].decode()
    got = (field(text, r"^Name: (.+)$"), field(text, r"^Version: (.+)$"))
    written = r"PKG-INFO|setup\.cfg|[^/]+\.egg-info/[^/]+"
elif a.file.endswith(".gem"):
    outer = tar_files(raw)
    text = gzip.decompress(outer["metadata.gz"]).decode()
    got = (field(text, r"^name: (.+)$"), field(text, r"^version: !ruby/object:Gem::Version\s+version: (.+)$"))
    got = tuple(x and x.strip("'\"") for x in got)
    files = tar_files(outer["data.tar.gz"])
elif a.file.endswith(".nupkg"):
    files = zip_files(raw)
    text = files[next(n for n in files if n.endswith(".nuspec") and "/" not in n)].decode("utf-8-sig")
    got = (field(text, r"<id>([^<]+)</id>"), field(text, r"<version>([^<]+)</version>"))
    written = r"[^/]+\.nuspec|_rels/\.rels|\[Content_Types\]\.xml|package/services/metadata/core-properties/[^/]+\.psmdcp"
elif a.file.endswith(".crate"):
    files = strip_top(tar_files(raw))
    text = files["Cargo.toml"].decode()
    got = (field(text, r'^name = "([^"]+)"'), field(text, r'^version = "([^"]+)"'))
    vcs = json.loads(files[".cargo_vcs_info.json"])["git"]
    if vcs["sha1"] != commit or vcs.get("dirty"):
        die(f"was packed from {vcs}, not from a clean {commit}")
    written = r"Cargo\.toml|Cargo\.lock|\.cargo_vcs_info\.json"
    rename = {"Cargo.toml.orig": "Cargo.toml"}
else:
    die("unknown kind of package")

if got != (a.name, a.version):
    die(f"says it is {got[0]} {got[1]}, expected {a.name} {a.version}")

tree = "" if a.tree in (".", "") else a.tree.strip("/") + "/"
blobs = {}
for row in subprocess.run(["git", "ls-tree", "-r", "-z", "--full-tree", commit], check=True, capture_output=True, text=True).stdout.split("\0"):
    if row:
        head, path = row.split("\t", 1)
        mode, kind, oid = head.split()
        if kind == "blob" and mode != "120000":
            blobs[path] = oid

same = built = 0
for name, body in sorted(files.items()):
    if name.startswith("/") or "\\" in name or ".." in name.split("/"):
        die(f"{name} is not a safe path")
    if written and re.fullmatch(written, name):
        continue
    if a.built and re.fullmatch(a.built, name):
        built += 1
        continue
    path = tree + rename.get(name, name)
    if path not in blobs:
        die(f"{name} is not in the commit (looked for {path})")
    if hashlib.sha1(b"blob %d\0" % len(body) + body).hexdigest() != blobs[path]:
        die(f"{name} differs from {path} in the commit")
    same += 1
if not same:
    die("no file to compare")
print(f"{a.file}: {a.name} {a.version}, {same} files equal to commit {commit[:12]}" + (f", {built} built files" if built else ""))
