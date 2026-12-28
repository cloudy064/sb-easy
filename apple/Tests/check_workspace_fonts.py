"""Check app and NSH font inputs after packaging, without loading the SDK."""
import json
from pathlib import Path
import plistlib

apple = Path(__file__).resolve().parents[1]
source = apple.parent / "nsh-ui/fonts"
name = "Vibe42Sans-Variable.ttf"
font = (source / name).read_bytes()
asset = "fonts/" + name
targets = json.loads((apple / "project.yml").read_text())["targets"]

for platform in ("iOS", "tvOS", "macOS"):
    app = targets["SBEasy-" + platform]
    folder = {"path": "../nsh-ui/fonts", "type": "folder", "buildPhase": "resources"}
    assert folder in app["sources"], platform
    assert folder not in targets["Tunnel-" + platform]["sources"], platform
    info = plistlib.loads((apple / app["settings"]["base"]["INFOPLIST_FILE"]).read_bytes())
    if platform == "macOS":
        assert info["ATSApplicationFontsPath"] == "fonts"
    else:
        assert asset in info["UIAppFonts"]

ios = apple / "Vendor/nsh/assets/nsh"
assert (ios / "assets" / asset).read_bytes() == font
assert ("asset:/" + asset).encode() in (ios / "bundle.nshc").read_bytes()
web = apple / "Vendor/nsh/web"
html = (web / "frame.html").read_text()
metadata = json.loads(html.split('id="nsh-app">', 1)[1].split("</script>", 1)[0])
assert asset in metadata["fonts"]
hashed = Path(metadata["assets"][asset])
assert hashed.parent == Path("assets/fonts") and hashed.suffix == ".ttf"
assert (web / hashed).read_bytes() == font
for notice in ("OFL.txt", "RESERVED-FONT-NAMES.txt"):
    assert (source / notice).read_bytes() == (ios / notice).read_bytes() == (web / notice).read_bytes()
print("Apple app, iOS NSH and offline macOS web font assets passed.")
