#!/usr/bin/env python3
"""The SBOM of a release (CycloneDX 1.6, JSON): every package in it, the SHA-256 of each built file, and what each one needs at
run time. Standard library only.

  python3 -I scripts/release/sbom.py --name N --version V --repo OWNER/REPO --packages PLAN.tsv --files DIR [--cargo DIR]... [--needs PURL PURL]... > out.cdx.json

PLAN.tsv is the output of plan.py. --cargo names a folder with a Cargo.toml and a Cargo.lock: its normal and build dependencies are
listed as cargo resolved them, with all features on (so every optional adapter counts). Test-only dependencies are left out.
"""
import argparse
import datetime
import hashlib
import json
import os
import subprocess
import tomllib
import uuid

ap = argparse.ArgumentParser()
ap.add_argument("--name", required=True)
ap.add_argument("--version", required=True)
ap.add_argument("--repo", required=True)
ap.add_argument("--packages", required=True)
ap.add_argument("--files", required=True)
ap.add_argument("--cargo", action="append", default=[])
ap.add_argument("--needs", action="append", nargs=2, default=[])
a = ap.parse_args()


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout.strip()


def purl(registry, name, version):
    kind = {"rubygems": "gem", "crates": "cargo"}.get(registry, registry)
    if registry == "jsr":
        return f"pkg:generic/jsr{name.replace('@', '/%40')}@{version}"
    return f"pkg:{kind}/{name.replace('@', '%40')}@{version}"


def component(ref, name, version, **more):
    return {"type": "library", "bom-ref": ref, "name": name, "version": version, "purl": ref, **more}


commit = git("rev-parse", "HEAD")
when = datetime.datetime.fromtimestamp(int(git("log", "-1", "--format=%ct")), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
root = f"pkg:github/{a.repo}@{commit}"
parts, needs, ours = {}, {root: set()}, {}
for row in open(a.packages, encoding="utf-8").read().splitlines():
    registry, name, version, _ = row.split("\t")
    ref = purl(registry, name, version)
    files = []
    stems = {f"{name.lstrip('@').replace('/', '-')}-{version}", f"{name.replace('-', '_')}-{version}", f"{name}.{version}"}
    folder = os.path.join(a.files, registry)
    for f in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
        if any(f.startswith(s + ".") or f.startswith(s + "-") for s in stems):
            with open(os.path.join(folder, f), "rb") as h:
                files.append({"type": "file", "bom-ref": f"{ref}#{f}", "name": f, "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(h.read()).hexdigest()}]})
    parts[ref] = component(ref, name, version, licenses=[{"license": {"id": "Apache-2.0"}}], **({"components": files} if files else {}))
    ours[(registry, name)] = ref
    needs[root].add(ref)
    needs[ref] = set()
for (registry, name), ref in ours.items():
    core = {k.lower(): v for (r, k), v in ours.items() if r == registry}.get(name.lower().removesuffix(".console").removesuffix("-console"))
    if core and core != ref:
        needs[ref].add(core)
for src, dst in a.needs:
    needs.setdefault(src, set()).add(dst)
    parts.setdefault(dst, component(dst, dst.split("/", 1)[1].rsplit("@", 1)[0].replace("%40", "@"), dst.rsplit("@", 1)[1]))

for folder in a.cargo:
    meta = json.loads(subprocess.run(["cargo", "metadata", "--format-version", "1", "--all-features", "--locked", "--manifest-path", f"{folder}/Cargo.toml"], check=True, capture_output=True, text=True).stdout)
    with open(f"{folder}/Cargo.lock", "rb") as f:
        sums = {(p["name"], p["version"]): p.get("checksum") for p in tomllib.load(f)["package"]}
    pkgs = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    todo, seen = [meta["resolve"]["root"]], set()
    while todo:
        i = todo.pop()
        if i in seen:
            continue
        seen.add(i)
        p = pkgs[i]
        ref = purl("crates", p["name"], p["version"])
        if ref not in parts:
            more = {}
            if sums.get((p["name"], p["version"])):
                more["hashes"] = [{"alg": "SHA-256", "content": sums[(p["name"], p["version"])]}]
            if p.get("license"):
                more["licenses"] = [{"expression": p["license"].replace("/", " OR ")}]
            parts[ref] = component(ref, p["name"], p["version"], **more)
        needs.setdefault(ref, set())
        for d in nodes[i]["deps"]:
            if any(k["kind"] in (None, "build") for k in d["dep_kinds"]):
                needs[ref].add(purl("crates", pkgs[d["pkg"]]["name"], pkgs[d["pkg"]]["version"]))
                todo.append(d["pkg"])

print(json.dumps({
    "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "serialNumber": "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, f"{root}#{a.name}@{a.version}")),
    "version": 1,
    "metadata": {"timestamp": when, "component": {"type": "library", "bom-ref": root, "name": a.name, "version": a.version, "purl": root}},
    "components": [parts[k] for k in sorted(parts)],
    "dependencies": [{"ref": k, "dependsOn": sorted(v)} for k, v in sorted(needs.items())],
}, indent=1))
