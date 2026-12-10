#!/usr/bin/env python3
"""Package the language bindings for their registries from the release archives. Local only: builds files, uploads nothing.

  scripts/release.sh                      # makes dist/v<version>/unicomm-v<version>-<platform>.{tar.gz,zip}
  scripts/package-bindings.py [--dist DIR] [--out DIR] [--only npm|pypi|nuget]...

Output (default DIR/packages): npm/*.tgz (one main + one per platform, esbuild style), pypi/*.whl (one per platform),
nuget/*.nupkg (one package, runtimes/<rid>/native/). Publishing is a separate, owner-run step: see docs/publishing.md.
"""
import argparse, base64, hashlib, io, json, os, re, shutil, subprocess, sys, tarfile, tempfile, zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIND = ROOT / "mvp" / "bindings"
# archive suffix, library file, npm platform-arch, wheel platform tag, NuGet RID.
# Linux is built on Debian 12 (glibc 2.36), hence manylinux_2_36.
TARGETS = [
    ("macos-arm64",  "libunicomm_core.dylib", "darwin-arm64", "macosx_11_0_arm64",       "osx-arm64"),
    ("linux-x64",    "libunicomm_core.so",    "linux-x64",    "manylinux_2_36_x86_64",   "linux-x64"),
    ("linux-arm64",  "libunicomm_core.so",    "linux-arm64",  "manylinux_2_36_aarch64",  "linux-arm64"),
    ("windows-x64",  "unicomm_core.dll",      "win32-x64",    "win_amd64",               "win-x64"),
    ("windows-arm64","unicomm_core.dll",      "win32-arm64",  "win_arm64",               "win-arm64"),
]
NPM_OS = {"darwin": "darwin", "linux": "linux", "win32": "win32"}
REPO = "https://github.com/muthuishere/unicomm"


def run(cmd, **kw):
    r = subprocess.run(cmd, text=True, capture_output=True, **kw)
    if r.returncode:
        sys.exit("FAILED: " + " ".join(map(str, cmd)) + "\n" + r.stdout + r.stderr)
    return r.stdout


def version():
    return re.search(r'^version = "(.*)"', (ROOT / "mvp" / "Cargo.toml").read_text(), re.M).group(1)


def extract_lib(dist: Path, ver: str, suffix: str, lib: str) -> bytes:
    base = dist / f"unicomm-v{ver}-{suffix}"
    member = f"unicomm-v{ver}-{suffix}/{lib}"
    if (dist / f"{base.name}.zip").exists():
        with zipfile.ZipFile(dist / f"{base.name}.zip") as z:
            return z.read(member)
    with tarfile.open(dist / f"{base.name}.tar.gz") as t:
        return t.extractfile(member).read()


def npm(libs, ver, out: Path, work: Path):
    out.mkdir(parents=True, exist_ok=True)
    opt = {}
    for suffix, lib, plat, _, _ in TARGETS:
        name = f"@muthuishere/unicomm-{plat}"
        d = work / ("npm-" + plat); d.mkdir(parents=True)
        (d / lib).write_bytes(libs[suffix])
        shutil.copy(ROOT / "LICENSE", d / "LICENSE")
        osn, cpu = plat.split("-")
        pkg = {"name": name, "version": ver, "description": f"UniComm native library for {plat}", "license": "Apache-2.0",
               "os": [osn], "cpu": [cpu], "files": [lib], "repository": {"type": "git", "url": REPO + ".git"}}
        if osn == "linux": pkg["libc"] = ["glibc"]
        (d / "package.json").write_text(json.dumps(pkg, indent=2) + "\n")
        run(["npm", "pack", "--pack-destination", str(out)], cwd=d)
        opt[name] = ver
    # main package: compiled JS (Node refuses to strip types inside node_modules), no native library
    src = BIND / "ts"; d = work / "npm-main"; shutil.copytree(src, d, ignore=shutil.ignore_patterns("node_modules", "*.dylib", "*.so", "*.dll"))
    run(["npm", "ci", "--ignore-scripts"], cwd=d)
    run(["npm", "install", "--no-save", "--ignore-scripts", "@types/node@24"], cwd=d)
    run(["npx", "-y", "-p", "typescript@5", "tsc", "unicomm.ts", "--outDir", "build", "--declaration", "--module", "nodenext",
         "--moduleResolution", "nodenext", "--target", "es2022", "--skipLibCheck", "--strict", "false"], cwd=d)
    pub = work / "npm-main-pub"; pub.mkdir()
    for f in ("unicomm.js", "unicomm.d.ts"): shutil.copy(d / "build" / f, pub / f)
    shutil.copy(ROOT / "LICENSE", pub / "LICENSE")
    readme = BIND / "README.md"
    if readme.exists(): shutil.copy(readme, pub / "README.md")
    pj = json.loads((src / "package.json").read_text())
    pj.update({"version": ver, "main": "unicomm.js", "types": "unicomm.d.ts", "exports": {".": {"types": "./unicomm.d.ts", "default": "./unicomm.js"}},
               "files": ["unicomm.js", "unicomm.d.ts", "README.md"], "optionalDependencies": opt, "license": "Apache-2.0",
               "repository": {"type": "git", "url": REPO + ".git", "directory": "mvp/bindings/ts"}, "scripts": {}})
    (pub / "package.json").write_text(json.dumps(pj, indent=2) + "\n")
    run(["npm", "pack", "--pack-destination", str(out)], cwd=pub)


def wheel(libs, ver, out: Path):
    out.mkdir(parents=True, exist_ok=True)
    pysrc = BIND / "python" / "unicomm"
    meta = (f"Metadata-Version: 2.1\nName: unicomm\nVersion: {ver}\n"
            "Summary: HTTPS / HTTP/3 client with a configurable TLS 1.3 key-exchange policy (hybrid ML-KEM by default) backed by the UniComm Rust core\n"
            f"Home-page: {REPO}\nLicense: Apache-2.0\nClassifier: License :: OSI Approved :: Apache Software License\n"
            "Classifier: Development Status :: 3 - Alpha\nRequires-Python: >=3.9\n\n" + "UniComm: post-quantum TLS client. Prototype, not audited. See " + REPO + "\n")
    for suffix, lib, _, tag, _ in TARGETS:
        dist_info = f"unicomm-{ver}.dist-info"
        files = {f"unicomm/{p.name}": p.read_bytes() for p in sorted(pysrc.iterdir()) if p.suffix in (".py", ".typed")}
        files[f"unicomm/{lib}"] = libs[suffix]
        files[f"{dist_info}/METADATA"] = meta.encode()
        files[f"{dist_info}/WHEEL"] = f"Wheel-Version: 1.0\nGenerator: scripts/package-bindings.py\nRoot-Is-Purelib: false\nTag: py3-none-{tag}\n".encode()
        files[f"{dist_info}/licenses/LICENSE"] = (ROOT / "LICENSE").read_bytes()
        rec = "".join(f"{n},sha256={base64.urlsafe_b64encode(hashlib.sha256(b).digest()).rstrip(b'=').decode()},{len(b)}\n" for n, b in files.items())
        files[f"{dist_info}/RECORD"] = (rec + f"{dist_info}/RECORD,,\n").encode()
        with zipfile.ZipFile(out / f"unicomm-{ver}-py3-none-{tag}.whl", "w", zipfile.ZIP_DEFLATED) as z:
            for n, b in files.items(): z.writestr(n, b)


def nuget(libs, ver, out: Path, work: Path):
    out.mkdir(parents=True, exist_ok=True)
    d = work / "nuget"; shutil.copytree(BIND / "csharp" / "UniComm", d, ignore=shutil.ignore_patterns("bin", "obj"))
    for suffix, lib, _, _, rid in TARGETS:
        p = d / "runtimes" / rid / "native"; p.mkdir(parents=True); (p / lib).write_bytes(libs[suffix])
    run(["dotnet", "pack", "-c", "Release", "-o", str(out), "-p:Version=" + ver], cwd=d)


def main():
    ap = argparse.ArgumentParser(); ver = version()
    ap.add_argument("--dist", default=str(ROOT / "dist" / f"v{ver}")); ap.add_argument("--out"); ap.add_argument("--only", action="append", choices=["npm", "pypi", "nuget"])
    a = ap.parse_args(); dist = Path(a.dist); out = Path(a.out) if a.out else dist / "packages"; only = a.only or ["npm", "pypi", "nuget"]
    missing = [s for s, *_ in TARGETS if not any((dist / f"unicomm-v{ver}-{s}{e}").exists() for e in (".tar.gz", ".zip"))]
    if missing: sys.exit(f"missing release archives in {dist}: {missing}\nrun scripts/release.sh first (all four platforms), or pass --dist")
    libs = {s: extract_lib(dist, ver, s, lib) for s, lib, *_ in TARGETS}
    with tempfile.TemporaryDirectory() as w:
        w = Path(w)
        if "npm" in only: npm(libs, ver, out / "npm", w)
        if "pypi" in only: wheel(libs, ver, out / "pypi")
        if "nuget" in only: nuget(libs, ver, out / "nuget", w)
    for p in sorted(out.rglob("*")):
        if p.is_file(): print(f"{p.relative_to(out)}  {p.stat().st_size // 1024} KiB")


main()
