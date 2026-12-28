# Open-source notice

The sb-easy Android client links the sing-box `libbox` library into the APK.

- Project: sing-box
- Copyright: 2022–2026 nekohasekai and contributors
- License: GNU General Public License, version 3 or later
- Upstream source: <https://github.com/SagerNet/sing-box>
- Embedded version in the development preview: 1.14.3
- Embedded revision: `7054cac5124465ffdb145870d7c01885566711b1`

The libbox build is reproducible through [`scripts/build-libbox.sh`](scripts/build-libbox.sh).
The script fetches the exact corresponding source, verifies its revision, and
applies the GPL extensions in `libbox-overlay/` with
`scripts/apply-capture-overlay.py`, and builds the AAR with the pinned gomobile
and Android NDK versions. The extensions add opt-in raw TUN packet capture,
connection attribution and an authenticated local endpoint for per-node HTTPS
comparisons. The comparison sends a HEAD request through one candidate without
writing to the core's URLTest history.

The capture extension statically links libpcap 1.10.6 for standard BPF capture
filter compilation and user-space packet evaluation (BSD-style licenses).
The unmodified corresponding source and license are included in
`third_party/libpcap-1.10.6.tar.xz` (`LICENSE` inside the archive).
Upstream: <https://www.tcpdump.org/> and <https://github.com/the-tcpdump-group/libpcap>.
SHA-256: `ec97d1206bdd19cb6bdd043eaa9f0037aa732262ec68e070fd7c7b5f834d5dfc`.
`scripts/build-capture-pcap.sh` verifies this archive and builds static libraries
for all four Android ABIs with the pinned NDK. Rebuilding additionally requires
CMake, flex, bison and xz/tar. Host Go tests require the libpcap development package.
Only the null capture backend is compiled; the VPN supplies the packets directly.
This product includes software developed by the Computer Systems Engineering
Group at Lawrence Berkeley Laboratory. Upstream copyright notices, including
those of The Regents of the University of California and The Tcpdump Group,
are preserved in the bundled unmodified source archive; the top-level license
is also reproduced in `third_party/libpcap-LICENSE`.

An Android release must also carry the corresponding
`sing-box-1.14.3-sb-capture-source.tar.gz`, containing the pinned upstream
source plus the capture extension, routing hooks and site probe used in that build, so
APK recipients can obtain the corresponding source without relying on a moving
branch or tag. The previously published Android 1.3.4 uses 1.13.12 and its
matching `sing-box-1.13.12-sb-capture-source.tar.gz`. The 1.4.0 development preview
provides its own 1.14.3 source archive with its test-signed APKs. For version
1.6.0 use the source archive paired with that release, which also includes the
site probe changes.

The GPL grants recipients the right to obtain, study, modify, and redistribute
the corresponding source under its terms. The full license text is available
in the pinned upstream source as `LICENSE` and from
<https://www.gnu.org/licenses/gpl-3.0.html>.

This software is provided without warranty, including implied warranties of
merchantability or fitness for a particular purpose.

The Android client also includes ZXing and ZXing Android Embedded for local
camera and gallery QR-code decoding. They are distributed under the Apache
License 2.0:

- ZXing: <https://github.com/zxing/zxing>
- ZXing Android Embedded: <https://github.com/journeyapps/zxing-android-embedded>

## NSH interface and typeface

The default Android 8+ builds embed [Native Shell 0.11.0](https://github.com/longbridge/nsh/tree/v0.11.0).
Copyright 2026 Longbridge. The Apache License 2.0 is packaged at `assets/nsh/LICENSE-APACHE.txt`.

These builds also bundle [Vibe42 Sans](https://github.com/vibe42-ai/vibe42-fonts),
copyright 2026 The Vibe42 Fonts Project Authors, under the SIL Open Font License 1.1.
See `assets/nsh/OFL.txt` and `assets/nsh/RESERVED-FONT-NAMES.txt` in the APK.
