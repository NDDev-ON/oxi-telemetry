"""Third-party notices for oxi-telemetry. Run from the repository root."""

import json
import re
import subprocess
import tomllib
from collections import defaultdict
from pathlib import Path

TARGET = "x86_64-unknown-linux-gnu"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
CRATE = "oxi-telemetry"
LOCAL = re.compile(rb"file://|/(home|Users|root|tmp|var/tmp|dev/shm)/|[.]cargo/")


def dependencies():
    cmd = [
        "cargo",
        "metadata",
        "--locked",
        "--all-features",
        "--format-version",
        "1",
        "--filter-platform",
        TARGET,
    ]
    data = json.loads(subprocess.check_output(cmd))
    packages = {p["id"]: p for p in data["packages"]}
    nodes = {n["id"]: n["deps"] for n in data["resolve"]["nodes"]}
    members = set(data["workspace_members"])
    (root_pkg,) = [i for i in members if packages[i]["name"] == CRATE]
    pending, seen = [root_pkg], set()
    while pending:
        ident = pending.pop()
        if ident in seen:
            continue
        seen.add(ident)
        pkg = packages[ident]
        if any("proc-macro" in t["kind"] for t in pkg["targets"]):
            continue
        if ident not in members:
            yield pkg
        for dep in nodes[ident]:
            if any(k["kind"] is None for k in dep["dep_kinds"]):
                pending.append(dep["pkg"])


def read_notice(path: Path) -> bytes:
    if path.resolve() != path:
        raise SystemExit(f"Invalid license path: {path}")
    text = path.read_bytes()
    if not text.strip() or LOCAL.search(text):
        raise SystemExit(f"Empty notice or local path in notice: {path}")
    return text


def documents(root: Path, pkg: dict, apache: Path, mit: Path):
    licenses = set()
    if pkg["license_file"]:
        licenses.add((root / pkg["license_file"]).resolve())
    for f in sorted(root.rglob("*")):
        if not f.is_file():
            continue
        upper = f.name.upper()
        if (
            upper.startswith(("LICENSE", "LICENCE", "UNLICENSE", "COPYING"))
            or f.parent.name.upper() == "LICENSES"
        ):
            licenses.add(f.resolve())
        elif upper.startswith(("COPYRIGHT", "NOTICE", "AUTHORS")):
            yield str(f.relative_to(root)), read_notice(f.resolve())
    if licenses:
        for f in sorted(licenses):
            yield str(f.relative_to(root)), read_notice(f)
        return

    decl = (pkg["license"] or "").strip()
    if "Apache-2.0" in decl:
        yield "Standard Apache-2.0 text", read_notice(apache)
    elif "MIT" in decl:
        yield "Standard MIT text", read_notice(mit)
    else:
        raise SystemExit(f"Missing license text for {pkg['name']} ({decl})")


def main():
    lock = tomllib.loads(Path("Cargo.lock").read_text())
    checksums = {
        (p["name"], p["version"]): p["checksum"]
        for p in lock["package"]
        if p.get("source") == REGISTRY
    }
    packages = sorted(dependencies(), key=lambda p: (p["name"], p["version"]))
    apache = Path("LICENSE").resolve()
    (serde,) = [p for p in packages if p["name"] == "serde"]
    mit = Path(serde["manifest_path"]).with_name("LICENSE-MIT").resolve()
    texts = defaultdict(list)

    print(f"{CRATE} ({TARGET}), normal Cargo dependencies including optional features")
    print("Package, version, declared license, source URL, SHA-256\n")
    for pkg in packages:
        name, version, source = pkg["name"], pkg["version"], pkg["source"]
        label = f"{name} {version}"
        if source != REGISTRY:
            raise SystemExit(f"Unexpected non-crates.io source for {label}: {source}")
        url = f"https://static.crates.io/crates/{name}/{name}-{version}.crate"
        ref = checksums[name, version]
        print(label, pkg["license"] or "See license file", url, ref)
        root = Path(pkg["manifest_path"]).parent.resolve()
        for title, text in documents(root, pkg, apache, mit):
            texts[text].append(f"{label} / {title}")

    for text, titles in texts.items():
        print("\n" + "=" * 72)
        print(*titles, sep="\n")
        print("\n" + text.decode(errors="replace"))


if __name__ == "__main__":
    main()
