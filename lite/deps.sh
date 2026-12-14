#!/usr/bin/env bash
# Only HTTP(S), no shared-library dependencies on the device.
set -eu -o pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
target=${1:?expected linux-amd64, android-arm64, android-arm or android-amd64}
base="$root/build/lite"
dl="$base/downloads"
out="$base/$target"
prefix="$out/deps"
mkdir -p "$dl" "$out" "$prefix" "$base/work"
fetch() {
    local url="$1" name="$2" hash="$3"
    if ! test -f "$dl/$name"; then
        curl -q --proto '=https' --proto-redir '=https' -fsSL --max-time 180 --retry 3 "$url" -o "$dl/$name.$$.tmp"
        mv "$dl/$name.$$.tmp" "$dl/$name"
    fi
    echo "$hash  $dl/$name" | sha256sum --check --status || { echo "$name checksum failed" >&2; exit 1; }
}
mbed=mbedtls-3.6.8
curl_ver=curl-8.24.0
fetch "https://github.com/Mbed-TLS/mbedtls/releases/download/$mbed/$mbed.tar.bz2" "$mbed.tar.bz2" bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b
fetch "https://curl.se/download/$curl_ver.tar.xz" "$curl_ver.tar.xz" fc2186817a3966cc99567da5d7284bcd5ed0538d654a634f666ebeeeebe4b174
fetch "https://curl.se/ca/cacert-2026-12-03.pem" cacert.pem e356a5219f234da64b8589947e3a6f1ed9fc0906358c8d354d804bf3c0ff2f12
for archive in "$mbed.tar.bz2" "$curl_ver.tar.xz"; do
    if ! test -d "$base/work/${archive%.tar.*}"; then
        tar --no-same-owner -xf "$dl/$archive" -C "$base/work"
    fi
done
case "$target" in
    linux-amd64) abi= ;;
    android-arm64) abi=arm64-v8a ;;
    android-arm) abi=armeabi-v7a ;;
    android-amd64) abi=x86_64 ;;
    *) exit 2 ;;
esac
args=(-DCMAKE_BUILD_TYPE=MinSizeRel -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_INSTALL_LIBDIR=lib
      -DCMAKE_C_FLAGS="-ffunction-sections -fdata-sections -fPIC -fstack-protector-strong -ffile-prefix-map=$base=." -DBUILD_SHARED_LIBS=OFF)
if [[ -n "$abi" ]]; then
    ndk_version=$(python3 "$root/scripts/runtime-manifest.py" get android.ndk_version)
    ndk=${ANDROID_NDK_HOME:-${ANDROID_HOME:-$HOME/.cache/sb-easy-android-sdk}/ndk/$ndk_version}
    grep -Fq "$ndk_version" "$ndk/source.properties"
    args+=(-DCMAKE_TOOLCHAIN_FILE="$ndk/build/cmake/android.toolchain.cmake" -DANDROID_PLATFORM=android-28 -DANDROID_ABI="$abi")
fi
build_lib() {
    local name="$1"
    shift
    cmake -S "$base/work/$name" -B "$out/$name" "${args[@]}" "$@"
    cmake --build "$out/$name" --parallel "${JOBS:-5}"
    cmake --install "$out/$name"
}
build_lib "$mbed" -DENABLE_TESTING=OFF -DENABLE_PROGRAMS=OFF -DMBEDTLS_FATAL_WARNINGS=OFF
features=()
for flag in ALTSVC COOKIES DICT DOH FILE FTP GOPHER HSTS HTTP_AUTH IMAP IPFS LDAP LDAPS MIME MQTT NETRC POP3 RTSP SMTP TELNET TFTP WEBSOCKETS; do
    features+=("-DCURL_DISABLE_$flag=ON")
done
build_lib "$curl_ver" -DBUILD_CURL_EXE=OFF -DBUILD_TESTING=OFF -DBUILD_EXAMPLES=OFF -DBUILD_LIBCURL_DOCS=OFF \
    -DBUILD_MISC_DOCS=OFF -DENABLE_CURL_MANUAL=OFF -DCURL_USE_MBEDTLS=ON -DCURL_USE_OPENSSL=OFF \
    -DMBEDTLS_INCLUDE_DIR="$prefix/include" -DMBEDTLS_LIBRARY="$prefix/lib/libmbedtls.a" \
    -DMBEDX509_LIBRARY="$prefix/lib/libmbedx509.a" -DMBEDCRYPTO_LIBRARY="$prefix/lib/libmbedcrypto.a" \
    -DCURL_USE_LIBPSL=OFF -DCURL_USE_LIBSSH2=OFF -DUSE_LIBIDN2=OFF -DCURL_USE_PKGCONFIG=OFF \
    -DUSE_NGHTTP2=OFF -DCURL_ZLIB=OFF -DCURL_ZSTD=OFF -DCURL_BROTLI=OFF \
    -DCURL_DISABLE_PROXY=OFF -DCURL_CA_BUNDLE=none -DCURL_CA_PATH=none "${features[@]}"
