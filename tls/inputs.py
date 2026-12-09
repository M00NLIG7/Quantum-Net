"""Fetch build inputs once; runtime commands never resolve dependencies."""

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import shutil
import tarfile
import tempfile
import urllib.parse
import urllib.request
import zipfile

LOCK = Path(__file__).with_name("dependencies.lock.json")
MAX_DOWNLOAD = 256 * 1024 * 1024


def load_lock(path=LOCK):
    lock = json.loads(Path(path).read_text())
    if lock.get("schema") != "quantum-net.tls-lock/v1":
        raise ValueError("unsupported dependency lock")
    return lock


def records(lock, architectures=("amd64", "arm64")):
    for category in ("sources", "wheels"):
        for item in lock[category]:
            yield category + "/" + filename(item["file"]), item
    for architecture in architectures:
        if architecture not in ("amd64", "arm64"):
            raise ValueError("unsupported architecture")
        for item in lock["packages"][architecture]:
            yield "debs/" + architecture + "/" + filename(item["file"]), item


def filename(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.+~:-]+", value):
        raise ValueError("unsafe input filename")
    if value in (".", ".."):
        raise ValueError("unsafe input filename")
    return value


def verify_file(path, digest):
    path = Path(path)
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("invalid SHA-256")
    if path.is_symlink() or not path.is_file():
        raise ValueError("input is absent or not a regular file: " + path.name)
    calculated = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            calculated.update(block)
    if calculated.hexdigest() != digest:
        raise ValueError("input SHA-256 mismatch: " + path.name)


def verify(directory, lock, architectures=("amd64", "arm64")):
    root = Path(directory)
    if root.is_symlink():
        raise ValueError("input directory must not be a symlink")
    for relative, item in records(lock, architectures):
        path = root / relative
        if any(parent.is_symlink() for parent in (path.parent, path.parent.parent)):
            raise ValueError("input directory must not be a symlink")
        verify_file(path, item["sha256"])
    for architecture in architectures:
        expected = {item["file"] for item in lock["packages"][architecture]}
        actual = {path.name for path in (root / "debs" / architecture).iterdir()}
        if actual != expected:
            raise ValueError("unexpected package input")


def fetch(directory, lock, architectures=("amd64", "arm64")):
    root = Path(directory)
    root.mkdir(parents=True, exist_ok=True)
    if root.is_symlink():
        raise ValueError("output directory must not be a symlink")
    for relative, item in records(lock, architectures):
        destination = root / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        if any(
            parent.is_symlink()
            for parent in (destination.parent, destination.parent.parent)
        ):
            raise ValueError("input directory must not be a symlink")
        if destination.exists() or destination.is_symlink():
            verify_file(destination, item["sha256"])
            continue
        url = item["url"]
        if urllib.parse.urlsplit(url).scheme != "https":
            raise ValueError("dependency fetch requires HTTPS")
        temporary = None
        try:
            with urllib.request.urlopen(url, timeout=60) as response:
                if urllib.parse.urlsplit(response.url).scheme != "https":
                    raise ValueError("dependency redirect requires HTTPS")
                with tempfile.NamedTemporaryFile(
                    dir=destination.parent, delete=False
                ) as stream:
                    temporary = Path(stream.name)
                    size = 0
                    while block := response.read(1024 * 1024):
                        size += len(block)
                        if size > MAX_DOWNLOAD:
                            raise ValueError("dependency download exceeds limit")
                        stream.write(block)
            verify_file(temporary, item["sha256"])
            # A concurrent fetch must not replace a file another process published.
            os.link(temporary, destination)
            print(relative, item["sha256"], flush=True)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
    verify(root, lock, architectures)


def safe_member(name):
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError("unsafe archive path")
    return path


def extract_tar(source, destination, expected_root):
    target = Path(destination)
    with tarfile.open(source) as archive:
        members = []
        names = set()
        total = 0
        for member in archive:
            path = safe_member(member.name)
            if not path.parts or path.parts[0] != expected_root:
                raise ValueError("source archive has unexpected root")
            if str(path) in names:
                raise ValueError("duplicate source archive path")
            names.add(str(path))
            total += member.size
            if len(names) > 50000 or total > 512 * 1024 * 1024:
                raise ValueError("source archive exceeds extraction limit")
            if member.issym():
                link = PurePosixPath(member.linkname)
                resolved = posixpath.normpath(str(path.parent / link))
                if link.is_absolute() or not resolved.startswith(expected_root + "/"):
                    raise ValueError("source archive has unsafe link")
            elif not member.isfile() and not member.isdir():
                raise ValueError("source archive has special file")
            members.append((member, path))
        # The pinned builder's Python lacks tarfile filters. Write ordinary files
        # before creating any links, and never restore archive owners or setuid bits.
        for member, path in members:
            if member.issym():
                continue
            output = target / str(path)
            output.parent.mkdir(parents=True, exist_ok=True)
            if member.isdir():
                output.mkdir(exist_ok=True)
            else:
                with (
                    archive.extractfile(member) as incoming,
                    output.open("xb") as outgoing,
                ):
                    shutil.copyfileobj(incoming, outgoing)
                output.chmod(0o755 if member.mode & 0o111 else 0o644)
        for member, path in members:
            if member.issym():
                output = target / str(path)
                output.parent.mkdir(parents=True, exist_ok=True)
                output.symlink_to(member.linkname)


def extract(directory, destination, lock, architecture):
    verify(directory, lock, (architecture,))
    target = Path(destination)
    target.mkdir(parents=True, exist_ok=False)
    for item in lock["sources"]:
        extract_tar(Path(directory) / "sources" / item["file"], target, item["root"])
    packages = target / "python"
    packages.mkdir()
    for item in lock["wheels"]:
        with zipfile.ZipFile(Path(directory) / "wheels" / item["file"]) as archive:
            for info in archive.infolist():
                safe_member(info.filename)
                if (info.external_attr >> 16) & 0o170000 == 0o120000:
                    raise ValueError("wheel symlink is not supported")
                if (packages / info.filename).exists():
                    raise ValueError("wheel path collision")
            archive.extractall(packages)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("fetch", "verify", "extract"))
    parser.add_argument("--directory", required=True, type=Path)
    parser.add_argument("--architecture", choices=("amd64", "arm64"))
    parser.add_argument("--destination", type=Path)
    args = parser.parse_args()
    lock = load_lock()
    architectures = (args.architecture,) if args.architecture else ("amd64", "arm64")
    if args.command == "fetch":
        fetch(args.directory, lock, architectures)
    elif args.command == "verify":
        verify(args.directory, lock, architectures)
    else:
        if not args.destination or not args.architecture:
            parser.error("extract requires --destination and --architecture")
        extract(args.directory, args.destination, lock, args.architecture)


if __name__ == "__main__":
    main()
