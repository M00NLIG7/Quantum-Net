"""TLS pilot acceptance requires immutable inputs and confined archive paths."""

import json
from pathlib import Path
import shutil
import tarfile
import tempfile
import unittest

from tls.inputs import extract_tar, filename, load_lock, safe_member, verify_file

ROOT = Path(__file__).resolve().parents[1]
PAYLOAD_SHA256 = "ad230fed0fb08023b146f0cfb8a0694ac90a7174ed9d6b12cc9b0a6353fe1f20"


class LockedInputTests(unittest.TestCase):
    def test_real_fixture_integrity_and_tamper(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "payload.txt"
            shutil.copyfile(ROOT / "fixtures/payload.txt", path)
            verify_file(path, PAYLOAD_SHA256)
            path.write_bytes(path.read_bytes() + b"changed")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                verify_file(path, PAYLOAD_SHA256)

    def test_symlink_does_not_count_as_verified_input(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "payload.txt"
            path.symlink_to(ROOT / "fixtures/payload.txt")
            with self.assertRaisesRegex(ValueError, "regular file"):
                verify_file(path, PAYLOAD_SHA256)

    def test_unknown_lock_schema_is_rejected(self):
        lock = json.loads((ROOT / "tls/dependencies.lock.json").read_text())
        lock["schema"] = "quantum-net.tls-lock/v2"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "lock.json"
            path.write_text(json.dumps(lock))
            with self.assertRaisesRegex(ValueError, "unsupported dependency lock"):
                load_lock(path)

    def test_input_names_cannot_escape_or_execute(self):
        for name in ("../payload.txt", "/payload.txt", "$(id)", "a;b", ".."):
            with self.subTest(name=name), self.assertRaises(ValueError):
                filename(name)
        self.assertEqual(
            filename("libjson-c-dev_0.16-2_arm64.deb"), "libjson-c-dev_0.16-2_arm64.deb"
        )

    def test_real_payload_archive_preserves_only_safe_modes_and_links(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "source.tar"
            with tarfile.open(archive, "w") as output:
                member = output.gettarinfo(
                    ROOT / "fixtures/payload.txt", arcname="bundle/payload.txt"
                )
                member.mode = 0o4644
                with (ROOT / "fixtures/payload.txt").open("rb") as payload:
                    output.addfile(member, payload)
                link = tarfile.TarInfo("bundle/link")
                link.type = tarfile.SYMTYPE
                link.linkname = "payload.txt"
                output.addfile(link)
            extract_tar(archive, root / "unpacked", "bundle")
            result = root / "unpacked/bundle/link"
            self.assertEqual(
                result.read_bytes(), (ROOT / "fixtures/payload.txt").read_bytes()
            )
            self.assertEqual((result.stat().st_mode & 0o7777), 0o644)

    def test_archive_link_escape_is_rejected_before_writing_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "source.tar"
            with tarfile.open(archive, "w") as output:
                output.add(ROOT / "fixtures/payload.txt", arcname="bundle/payload.txt")
                link = tarfile.TarInfo("bundle/link")
                link.type = tarfile.SYMTYPE
                link.linkname = "../../outside"
                output.addfile(link)
            with self.assertRaisesRegex(ValueError, "unsafe link"):
                extract_tar(archive, root / "unpacked", "bundle")
            self.assertFalse((root / "unpacked").exists())

    def test_archive_paths_stay_inside_destination(self):
        self.assertEqual(
            str(safe_member("openssl-3.5.10/LICENSE.txt")), "openssl-3.5.10/LICENSE.txt"
        )
        for name in ("../payload.txt", "/payload.txt", "root/../../payload.txt"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                safe_member(name)


if __name__ == "__main__":
    unittest.main()
