#!/usr/bin/env python3
import copy
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("client_release", ROOT / "scripts/client-release.py")
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


class ReleaseInventoryTest(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((ROOT / "config/client-releases.json").read_text())

    def test_published_and_development_are_separate(self):
        release.validate(self.data)
        major, minor, patch = release.version(self.data["published"]["android"]["version"])
        self.data["development"]["android"]["version"] = f"{major}.{minor}.{patch + 1}"
        self.data["development"]["android"]["version_code"] = self.data["published"]["android"]["version_code"]
        with self.assertRaises(ValueError):
            release.validate(self.data)

    def test_current_source_can_be_published_without_inventing_a_future_version(self):
        self.data["previews"].pop("android")
        published = self.data["published"]["android"]
        self.data["development"]["android"] = {"version": published["version"], "version_code": published["version_code"]}
        release.validate(self.data)
        self.data["development"]["android"]["version_code"] += 1
        with self.assertRaises(ValueError):
            release.validate(self.data)

    def test_redirected_or_incomplete_inventory_is_rejected(self):
        original = copy.deepcopy(self.data)
        self.data["published"]["android"]["artifacts"][0]["url"] = "https://other.invalid/app.apk"
        with self.assertRaises(ValueError):
            release.validate(self.data)
        original["published"]["android"]["artifacts"].pop()
        with self.assertRaises(ValueError):
            release.validate(original)

    def test_withdrawn_platform_and_stable_channel_are_valid(self):
        del self.data["published"]["android"]
        self.data["published"]["windows"] = self.data["previews"].pop("windows")
        with self.assertRaises(ValueError):
            release.validate(self.data)
        self.data["published"]["windows"]["channel"] = "stable"
        release.validate(self.data)
        self.data["published"]["windows"]["features"] = {"packet_capture": "false"}
        with self.assertRaises(ValueError):
            release.validate(self.data)

    def test_nsh_inventory_requires_a_compatibility_apk(self):
        android = self.data["previews"]["android"]
        android["nsh_packages"] = True
        android["artifacts"] = [a for a in android["artifacts"] if a["architecture"] != "legacy-universal"]
        with self.assertRaisesRegex(ValueError, "incomplete android"):
            release.validate(self.data)
        name = f"sb-easy-android-v{android['version']}-legacy-universal.apk"
        url = android["artifacts"][0]["url"].rsplit("/", 1)[0] + "/" + name
        android["artifacts"].append({**android["artifacts"][0], "name": name, "architecture": "legacy-universal", "url": url})
        release.validate(self.data)
        android["nsh_packages"] = False
        with self.assertRaisesRegex(ValueError, "incomplete android"):
            release.validate(self.data)

    def test_remote_asset_replacement_is_detected(self):
        expected = self.data["published"]["android"]
        actual = {"draft": False, "prerelease": False, "tag_name": expected["tag"], "html_url": expected["release_url"], "assets": [
            {"name": a["name"], "state": "uploaded", "size": a["size"], "digest": "sha256:" + a["sha256"], "browser_download_url": a["url"]}
            for a in expected["artifacts"]] + [
            {"name": expected[k].rsplit("/", 1)[1], "state": "uploaded", "browser_download_url": expected[k]}
            for k in ("source_url", "checksums_url")]}
        release.compare_published(expected, actual)
        actual["assets"][0]["digest"] = "sha256:" + "0" * 64
        with self.assertRaises(ValueError):
            release.compare_published(expected, actual)

    def test_preview_cannot_claim_stable_or_omit_a_package(self):
        for platform, item in self.data["previews"].items():
            with self.subTest(platform=platform):
                changed = copy.deepcopy(self.data)
                changed["previews"][platform]["channel"] = "stable"
                with self.assertRaises(ValueError):
                    release.validate(changed)
                changed["previews"][platform] = {**item, "artifacts": item["artifacts"][1:]}
                with self.assertRaises(ValueError):
                    release.validate(changed)

    def test_sync_requires_matching_local_files_github_and_tagged_source(self):
        tag, commit = "windows-preview.3", "1" * 40
        self.data["previews"].pop("windows")
        with tempfile.TemporaryDirectory() as dirname:
            directory = Path(dirname)
            base = "sb-easy-" + tag
            with tarfile.open(directory / (base + "-source.tar.gz"), "w:gz", pax_headers={"comment": commit}) as archive:
                for name in ("client-releases.json", "runtime-versions.json"):
                    raw = (ROOT / "config" / name).read_bytes()
                    member = tarfile.TarInfo(base + "/config/" + name)
                    member.size = len(raw)
                    archive.addfile(member, io.BytesIO(raw))
            for name in release.package_names("windows", self.data["development"]["windows"]["version"]):
                (directory / name).write_bytes(b"verified package")
            (directory / "SHA256SUMS.txt").write_text("".join(
                f"{release.sha256(p)}  {p.name}\n" for p in directory.iterdir()))
            assets = [{"name": p.name, "size": p.stat().st_size, "state": "uploaded",
                       "digest": "sha256:" + release.sha256(p),
                       "browser_download_url": f"{release.REPOSITORY}/releases/download/{tag}/{p.name}"}
                      for p in directory.iterdir()]
            actual = {"draft": False, "prerelease": True, "tag_name": tag, "assets": assets,
                      "html_url": release.REPOSITORY + "/releases/tag/" + tag}
            ref = {"object": {"type": "commit", "sha": commit}}
            responses = {"releases/tags/" + tag: actual, "git/ref/tags/" + tag: ref}
            with patch.object(release, "github", side_effect=responses.__getitem__):
                def sync():
                    return release.sync_preview(self.data, tag, ["windows"], directory)
                result = sync()
                self.assertEqual(result["published"], self.data["published"])
                self.assertNotIn("windows", self.data["previews"])
                self.assertEqual(result["previews"]["windows"]["commit"], commit)
                for key, value in (("draft", True), ("prerelease", False)):
                    with patch.dict(actual, {key: value}), self.assertRaises(ValueError):
                        sync()
                with patch.dict(ref["object"], sha="2" * 40), self.assertRaises(ValueError):
                    sync()
                for asset in assets:
                    with patch.dict(asset, digest="sha256:" + "0" * 64), self.assertRaises(ValueError):
                        sync()
                next(directory.glob("*.msi")).write_bytes(b"tampered")
                with self.assertRaises(ValueError):
                    sync()


if __name__ == "__main__":
    unittest.main()
