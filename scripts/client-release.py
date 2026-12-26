#!/usr/bin/env python3
"""Validate build identities and the reviewed published-download inventory.

This inventory is for the download page, not an updater trust root. Native
updates still require their independently signed catalogs/release manifests.
"""
import argparse
from datetime import datetime, timedelta, timezone
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import re
import sys
import tarfile
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "https://github.com/cloudy064/sb-easy"
MANIFEST = ROOT / "config/client-releases.json"
ANDROID_ABIS = ("arm64-v8a", "armeabi-v7a", "universal", "x86", "x86_64")


def version(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d+\.\d+\.\d+", value):
        raise ValueError("Application versions must be major.minor.patch")
    return tuple(map(int, value.split(".")))


def validate(data):
    if data.get("schema_version") != 1 or data.get("repository") != REPOSITORY:
        raise ValueError("Unsupported client manifest")
    development = data["development"]
    if set(development) != {"android", "windows", "linux", "apple", "service"}:
        raise ValueError("Missing application build identity")
    for entry in development.values():
        version(entry["version"])
    for platform, field in (("android", "version_code"), ("apple", "build")):
        value = development[platform][field]
        if type(value) is not int or not 0 < value < 2147483647:
            raise ValueError("Invalid native build number")
    if any(a > b for a, b in zip(version(development["windows"]["version"]), (255, 255, 65535))):
        raise ValueError("Windows version exceeds MSI limits")
    if type(development["android"].get("nsh_packages", False)) is not bool:
        raise ValueError("Invalid Android package variant")
    validate_inventory(development, data["published"], preview=False)
    validate_inventory(development, data.get("previews", {}), preview=True)


def validate_inventory(development, inventory, preview):
    for platform, release in inventory.items():
        if platform not in {"android", "windows", "linux", "apple"}:
            raise ValueError("Unknown published client platform")
        if version(release["version"]) > version(development[platform]["version"]):
            raise ValueError("Source version cannot precede its published release")
        version(release["core_version"])
        allowed = {"test-signed", "unsigned-preview"} if preview else {"test-signed", "stable"}
        if release["channel"] not in allowed:
            raise ValueError("Invalid signing status for this publication channel")
        if preview:
            if not re.fullmatch(r"[a-f0-9]{40}", release["commit"]):
                raise ValueError("Invalid preview commit")
            for field in ("source_sha256", "checksums_sha256"):
                if not re.fullmatch(r"[a-f0-9]{64}", release[field]):
                    raise ValueError("Invalid preview source or checksums digest")
        if platform == "android":
            same_version = release["version"] == development[platform]["version"]
            release_code = release["version_code"]
            source_code = development[platform]["version_code"]
            if type(release_code) is not int or release_code <= 0 or (same_version and release_code != source_code) or (not same_version and release_code >= source_code):
                raise ValueError("Android versionCode must match its published version or advance for a newer source version")
        features = release.get("features", {})
        if type(features) is not dict or any(key not in {"packet_capture", "http_debug"} or type(value) is not bool for key, value in features.items()):
            raise ValueError("Invalid published feature declarations")
        tag = release["tag"]
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", tag) or release["release_url"] != REPOSITORY + "/releases/tag/" + tag:
            raise ValueError("Published release URL is not bound to its tag")
        prefix = REPOSITORY + "/releases/download/" + tag + "/"
        for field in ("source_url", "checksums_url"):
            value = release[field]
            if not value.startswith(prefix) or not re.fullmatch(r"[A-Za-z0-9_.-]+", value[len(prefix):]):
                raise ValueError("Published source/checksum URL is outside its release")
        artifacts = release["artifacts"]
        names = set()
        for artifact in artifacts:
            name = artifact["name"]
            if name in names or not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
                raise ValueError("Invalid or duplicate artifact name")
            names.add(name)
            if artifact["url"] != prefix + name or release["version"] not in name:
                raise ValueError("Artifact URL/version does not match its release")
            if not re.fullmatch(r"[a-f0-9]{64}", artifact["sha256"]) or type(artifact["size"]) is not int or artifact["size"] <= 0:
                raise ValueError("Artifact needs its exact SHA-256 and byte length")
            if artifact["format"] not in {"apk", "msi", "zip", "deb", "dmg", "ipa"} or not name.endswith("." + artifact["format"]):
                raise ValueError("Artifact format mismatch")
        if not artifacts:
            raise ValueError("Published platforms need real downloadable artifacts")
        if platform != "apple":
            expected = package_names(platform, release["version"], release.get("nsh_packages", False))
            if {a["name"]: a["architecture"] for a in artifacts} != expected:
                raise ValueError(f"Incorrect or incomplete {platform} download inventory")


def package_names(platform, app_version, nsh_packages=False):
    if type(nsh_packages) is not bool or (nsh_packages and platform != "android"):
        raise ValueError("Invalid Android package variant")
    if platform == "android":
        # NSH requires API 26 and does not ship 32-bit x86. Keep the native
        # x86 APK and require a verified API 24 fallback for all four ABIs.
        variants = ANDROID_ABIS + (("legacy-universal",) if nsh_packages else ())
        return {f"sb-easy-android-v{app_version}-{abi}.apk": abi for abi in variants}
    if platform == "windows":
        base = f"sb-easy-{app_version}-windows-x64"
        return {base + ".msi": "x64", base + "-portable.zip": "x64"}
    return {f"sb-easy-desktop_{app_version}_amd64.deb": "amd64"}


def compare_published(expected, actual, preview=False):
    if actual.get("draft") is not False or actual.get("prerelease") is not preview or actual.get("tag_name") != expected["tag"] or actual.get("html_url") != expected["release_url"]:
        raise ValueError("Release is missing, private, or points at another tag")
    assets = {a["name"]: a for a in actual["assets"]}
    if len(assets) != len(actual["assets"]):
        raise ValueError("Duplicate GitHub asset")
    for artifact in expected["artifacts"]:
        remote = assets.get(artifact["name"], {})
        if remote.get("state") != "uploaded" or remote.get("size") != artifact["size"] or remote.get("digest") != "sha256:" + artifact["sha256"] or remote.get("browser_download_url") != artifact["url"]:
            raise ValueError("Published artifact metadata changed: " + artifact["name"])
    for kind in ("source", "checksums"):
        url = expected[kind + "_url"]
        remote = assets.get(url.rsplit("/", 1)[1], {})
        if remote.get("state") != "uploaded" or remote.get("browser_download_url") != url:
            raise ValueError("Published source or checksums are missing")
        if preview and remote.get("digest") != "sha256:" + expected[kind + "_sha256"]:
            raise ValueError("Published source or checksums changed")


@lru_cache(maxsize=None)
def github(path):
    url = "https://api.github.com/repos/cloudy064/sb-easy/" + path
    request = urllib.request.Request(url, headers={"User-Agent": "sb-easy-release-check", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(request, timeout=20) as response:
        raw = response.read(4 * 1024 * 1024 + 1)
    if len(raw) > 4 * 1024 * 1024:
        raise ValueError("Release metadata exceeds the limit")
    return json.loads(raw)


def tag_commit(tag):
    ref = github("git/ref/tags/" + tag)["object"]
    if ref["type"] == "tag":
        ref = github("git/tags/" + ref["sha"])["object"]
    if ref["type"] != "commit":
        raise ValueError("Expected a tag pointing to a commit")
    return ref["sha"]


def sha256(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def sync_preview(data, tag, platforms, directory):
    """Use locally reviewed artifacts. Never discover or promote a release implicitly."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", tag):
        raise ValueError("Invalid tag")
    actual = github("releases/tags/" + tag)
    commit = tag_commit(tag)
    source = directory / f"sb-easy-{tag}-source.tar.gz"
    if not source.is_file():
        source = directory / f"sb-easy-{tag.split('-preview.')[0]}-source.tar.gz"
    sums = directory / "SHA256SUMS.txt"
    checksums = {}
    for line in sums.read_text().splitlines():
        digest, name = line.split("  ", 1)
        if name in checksums or not re.fullmatch("[a-f0-9]{64}", digest):
            raise ValueError("Invalid checksum inventory")
        checksums[name] = digest

    def checked(path):
        digest = sha256(path)
        if checksums.get(path.name) != digest:
            raise ValueError("Local checksum mismatch: " + path.name)
        return digest

    prefix = REPOSITORY + "/releases/download/" + tag + "/"
    common = {
        "tag": tag, "release_url": REPOSITORY + "/releases/tag/" + tag,
        "commit": commit, "verified_at": datetime.now(timezone(timedelta(hours=8))).date().isoformat(),
        "source_url": prefix + source.name, "source_sha256": checked(source),
        "checksums_url": prefix + sums.name, "checksums_sha256": sha256(sums),
    }
    # Read the build identities from the tagged git archive, never from a later checkout.
    with tarfile.open(source, "r:gz") as archive:
        if archive.pax_headers.get("comment") != commit:
            raise ValueError("Source archive does not match the GitHub tag commit")
        def config(name):
            member = archive.getmember(source.name.removesuffix("-source.tar.gz") + "/config/" + name)
            if not member.isfile() or member.size > 1024 * 1024:
                raise ValueError("Invalid embedded release manifest")
            return json.load(archive.extractfile(member))
        identities = config("client-releases.json")["development"]
        common["core_version"] = config("runtime-versions.json")["sing_box"]["version"]

    changes = {}
    for platform in platforms:
        identity = identities[platform]
        app_version = identity["version"]
        old = data.get("previews", {}).get(platform)
        if old and version(app_version) < version(old["version"]):
            raise ValueError(f"Refusing to downgrade the {platform} preview")
        packages = []
        for name, arch in package_names(platform, app_version, identity.get("nsh_packages", False)).items():
            path = directory / name
            packages.append({"name": name, "format": path.suffix[1:], "architecture": arch,
                             "size": path.stat().st_size, "sha256": checked(path), "url": prefix + name})
        release = {**identity, **common, "artifacts": packages,
                   "channel": "test-signed" if platform == "android" else "unsigned-preview"}
        compare_published(release, actual, preview=True)
        if old and old["tag"] == tag:
            compare_published(old, actual, preview=True)
            if old["commit"] != commit:
                raise ValueError("Published tag was moved")
            if "features" in old:
                release["features"] = old["features"]
        changes[platform] = release
    updated = {**data, "previews": {**data.get("previews", {}), **changes}}
    validate(updated)
    return updated


def write_manifest(data):
    tmp = tempfile.NamedTemporaryFile(mode="w", dir=MANIFEST.parent, delete=False)
    path = Path(tmp.name)
    try:
        with tmp:
            json.dump(data, tmp, indent=2)
            tmp.write("\n")
        path.chmod(MANIFEST.stat().st_mode & 0o777)
        path.replace(MANIFEST)
    finally:
        path.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check")
    get = sub.add_parser("get"); get.add_argument("key")
    sub.add_parser("verify-published")
    artifact = sub.add_parser("verify-artifact"); artifact.add_argument("platform"); artifact.add_argument("file", type=Path)
    sync = sub.add_parser("sync-preview", help="Check and stage a GitHub prerelease from reviewed local files")
    sync.add_argument("tag")
    sync.add_argument("platforms", nargs="+", choices=("android", "windows", "linux"))
    sync.add_argument("--directory", type=Path, help="Release files, default dist/<tag>")
    sync.add_argument("--write", action="store_true", help="Replace the manifest after all checks pass")
    args = parser.parse_args()
    data = json.loads(MANIFEST.read_text())
    validate(data)
    if args.command == "get":
        value = data
        for key in args.key.split("."):
            value = value[key]
        print(value if isinstance(value, (str, int)) else json.dumps(value))
    elif args.command == "sync-preview":
        updated = sync_preview(data, args.tag, args.platforms, args.directory or ROOT / "dist" / args.tag)
        for platform in args.platforms:
            item = updated["previews"][platform]
            print(f"{platform} {item['version']} · {item['channel']} · {item['commit']}")
        if args.write:
            write_manifest(updated)
        else:
            print("Dry run. Use --write to update the download inventory.")
    elif args.command == "verify-published":
        for key in ("published", "previews"):
            for release in data.get(key, {}).values():
                tag = release["tag"]
                compare_published(release, github("releases/tags/" + tag), preview=key == "previews")
                if key == "previews" and tag_commit(tag) != release["commit"]:
                    raise ValueError("Published tag was moved")
        print("Published download tags, sizes, SHA-256 digests, source and checksums match")
    elif args.command == "verify-artifact":
        candidates = [a for key in ("published", "previews")
                      for a in data.get(key, {}).get(args.platform, {}).get("artifacts", [])
                      if a["name"] == args.file.name]
        if not candidates:
            raise ValueError("Artifact is not in the published inventory")
        digest = sha256(args.file)
        if not any(args.file.stat().st_size == a["size"] and digest == a["sha256"] for a in candidates):
            raise ValueError("Downloaded artifact does not match the reviewed published inventory")
        print("Verified " + args.file.name)
    else:
        apple = json.loads((ROOT / "apple/project.yml").read_text())["settings"]["base"]
        if apple["MARKETING_VERSION"] != data["development"]["apple"]["version"] or int(apple["CURRENT_PROJECT_VERSION"]) != data["development"]["apple"]["build"]:
            raise ValueError("Apple project identity differs from the client manifest")
        print("Client build identities and published download inventory are valid")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError) as error:
        sys.exit(str(error) or "Artifact is not in the published inventory")
