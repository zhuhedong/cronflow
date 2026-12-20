#!/usr/bin/env python3
"""Download, verify and stage the official proxy cores bundled into CoreFlow release packages.

Usage: fetch_cores.py --os {macos,linux,windows} --arch {arm64,amd64} [--out cores]

Every archive is checked against the SHA-256 published by the upstream release (GitHub asset
digest, `.dgst` file or checksum list), extracted without path traversal, and the binary is
verified to be a native executable (Mach-O / ELF / PE) for the requested OS and CPU.
"""
import argparse
import gzip
import hashlib
import json
import os
import pathlib
import re
import shutil
import struct
import tarfile
import tempfile
import urllib.request
import zipfile

MACHO_CPU = {"arm64": 0x0100000C, "amd64": 0x01000007}
ELF_MACHINE = {"arm64": 0xB7, "amd64": 0x3E}
PE_MACHINE = {"arm64": 0xAA64, "amd64": 0x8664}

parser = argparse.ArgumentParser()
parser.add_argument("--os", required=True, choices=["macos", "linux", "windows"])
parser.add_argument("--arch", required=True, choices=["arm64", "amd64"])
parser.add_argument("--out", default="cores")
args = parser.parse_args()

HEADERS = {"User-Agent": "CoreFlow-CI", "Accept": "application/vnd.github+json"}
if os.environ.get("GH_TOKEN", "").strip():
    HEADERS["Authorization"] = f"Bearer {os.environ['GH_TOKEN'].strip()}"


def http_get(url: str) -> bytes:
    req = urllib.request.Request(url, headers=HEADERS)
    with urllib.request.urlopen(req, timeout=180) as resp:
        return resp.read()


def expected_sha256(asset: dict, assets: list) -> str:
    m = re.match(r"^sha256:([0-9a-fA-F]{64})$", asset.get("digest") or "")
    if m:
        return m.group(1).lower()
    name = asset["name"]
    for item in assets:
        if item["name"] == f"{name}.dgst":
            txt = http_get(item["browser_download_url"]).decode("utf-8", "replace")
            m = re.search(r"SHA2-256\s*=\s*([0-9a-fA-F]{64})", txt)
            if m:
                return m.group(1).lower()
    for item in assets:
        if re.search(r"(?i)(checksum|sha256).*\.txt$", item["name"]):
            txt = http_get(item["browser_download_url"]).decode("utf-8", "replace")
            m = re.search(rf"(?m)([0-9a-fA-F]{{64}})\s+\*?{re.escape(name)}\b", txt)
            if m:
                return m.group(1).lower()
    raise RuntimeError(f"no official SHA-256 digest published for {name}")


def verify_native(path: pathlib.Path) -> None:
    head = path.read_bytes()[:4096]
    if args.os == "macos":
        if head[:4] == b"\xcf\xfa\xed\xfe" and struct.unpack("<I", head[4:8])[0] == MACHO_CPU[args.arch]:
            return
        if head[:4] == b"\xca\xfe\xba\xbe":
            count = struct.unpack(">I", head[4:8])[0]
            cpus = [struct.unpack(">I", head[8 + i * 20: 12 + i * 20])[0] for i in range(min(count, 16))]
            if MACHO_CPU[args.arch] in cpus:
                return
    elif args.os == "linux":
        if head[:4] == b"\x7fELF" and head[4] == 2 and struct.unpack("<H", head[18:20])[0] == ELF_MACHINE[args.arch]:
            return
    else:
        if head[:2] == b"MZ":
            pe = struct.unpack("<I", head[0x3C:0x40])[0]
            if head[pe:pe + 4] == b"PE\0\0" and struct.unpack("<H", head[pe + 4:pe + 6])[0] == PE_MACHINE[args.arch]:
                return
    raise RuntimeError(f"{path.name} is not a native {args.os}/{args.arch} executable")


def stage(repo: str, asset_patterns: list, member_pattern: str, out_name: str, tmp: pathlib.Path,
          out_dir: pathlib.Path, extra_members: tuple = ()) -> None:
    release = json.loads(http_get(f"https://api.github.com/repos/{repo}/releases/latest"))
    assets = release.get("assets") or []
    asset = next(
        (a for pattern in asset_patterns for a in assets if re.match(pattern, a["name"])),
        None,
    )
    if asset is None:
        raise RuntimeError(f"no {args.os}/{args.arch} asset in {repo} {release.get('tag_name')}")
    url = asset["browser_download_url"]
    if not url.startswith("https://github.com/"):
        raise RuntimeError(f"untrusted download URL {url}")
    want = expected_sha256(asset, assets)
    data = http_get(url)
    got = hashlib.sha256(data).hexdigest()
    if got != want:
        raise RuntimeError(f"SHA-256 mismatch for {asset['name']}: expected {want}, got {got}")
    archive = tmp / asset["name"]
    archive.write_bytes(data)
    dst = out_dir / out_name
    lower = asset["name"].lower()

    def safe(name: str) -> bool:
        parts = pathlib.PurePosixPath(name).parts
        return ".." not in parts and not name.startswith("/")

    if lower.endswith(".tar.gz"):
        with tarfile.open(archive, "r:gz") as tf:
            member = next(
                (m for m in tf.getmembers() if m.isfile() and safe(m.name)
                 and re.match(member_pattern, pathlib.PurePosixPath(m.name).name)),
                None,
            )
            if member is None:
                raise RuntimeError(f"{member_pattern} not found in {asset['name']}")
            dst.write_bytes(tf.extractfile(member).read())
    elif lower.endswith(".zip"):
        with zipfile.ZipFile(archive) as zf:
            info = next(
                (i for i in zf.infolist() if not i.is_dir() and safe(i.filename)
                 and re.match(member_pattern, pathlib.PurePosixPath(i.filename).name)),
                None,
            )
            if info is None:
                raise RuntimeError(f"{member_pattern} not found in {asset['name']}")
            dst.write_bytes(zf.read(info.filename))
            # Xray-core resolves `geoip:` / `geosite:` rules from data files next to its binary.
            for extra in extra_members:
                data_info = next(
                    (i for i in zf.infolist() if not i.is_dir() and safe(i.filename)
                     and pathlib.PurePosixPath(i.filename).name == extra),
                    None,
                )
                if data_info is None:
                    raise RuntimeError(f"{extra} not found in {asset['name']}")
                (out_dir / extra).write_bytes(zf.read(data_info.filename))
    elif lower.endswith(".gz"):
        with gzip.open(archive, "rb") as gf:
            dst.write_bytes(gf.read())
    else:
        raise RuntimeError(f"unsupported archive {asset['name']}")
    os.chmod(dst, 0o755)
    verify_native(dst)
    print(f"staged {out_name} from {repo} {release.get('tag_name')} ({asset['name']}, sha256 {got})")


def main() -> None:
    out_dir = pathlib.Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="coreflow-cores-"))
    a = args.arch
    exe = ".exe" if args.os == "windows" else ""
    sb_os = {"macos": "darwin", "linux": "linux", "windows": "windows"}[args.os]
    sb_ext = "zip" if args.os == "windows" else "tar.gz"
    mh_ext = "zip" if args.os == "windows" else "gz"
    xray_os = {"macos": "macos", "linux": "linux", "windows": "windows"}[args.os]
    xray_arch = "arm64-v8a" if a == "arm64" else "64"
    mihomo_patterns = (
        [rf"^mihomo-{sb_os}-amd64-compatible-v[0-9.]+\.{mh_ext}$", rf"^mihomo-{sb_os}-amd64-v[0-9.]+\.{mh_ext}$"]
        if a == "amd64"
        else [rf"^mihomo-{sb_os}-arm64-v[0-9.]+\.{mh_ext}$"]
    )
    try:
        stage("SagerNet/sing-box", [rf"^sing-box-[0-9.]+-{sb_os}-{a}\.{re.escape(sb_ext)}$"],
              rf"^sing-box{re.escape(exe)}$", f"sing-box{exe}", tmp, out_dir)
        stage("MetaCubeX/mihomo", mihomo_patterns, r"^mihomo.*$", f"mihomo{exe}", tmp, out_dir)
        stage("XTLS/Xray-core", [rf"^Xray-{xray_os}-{re.escape(xray_arch)}\.zip$"],
              rf"^xray{re.escape(exe)}$", f"xray{exe}", tmp, out_dir,
              extra_members=("geoip.dat", "geosite.dat"))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


main()
