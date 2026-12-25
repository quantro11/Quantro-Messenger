#!/usr/bin/env bash
# Reproducible Zero-Gradle Android APK builder for Quantro Messenger
# Uses Android SDK 34 (aapt2 + javac + d8 + zipalign + apksigner)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
SDK_DIR="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-/opt/android-sdk}}"
BUILD_TOOLS="${SDK_DIR}/build-tools/34.0.0"
ANDROID_JAR="${SDK_DIR}/platforms/android-34/android.jar"

if [ -d "/usr/lib/jvm/java-17-openjdk-arm64" ]; then
  export JAVA_HOME="/usr/lib/jvm/java-17-openjdk-arm64"
  export PATH="${JAVA_HOME}/bin:${PATH}"
elif [ -d "/usr/lib/jvm/java-17-openjdk-amd64" ]; then
  export JAVA_HOME="/usr/lib/jvm/java-17-openjdk-amd64"
  export PATH="${JAVA_HOME}/bin:${PATH}"
fi

VERSION_NAME="${QUANTRO_APK_VERSION:-26.1.0}"
VERSION_CODE="${QUANTRO_APK_CODE:-26100}"

BUILD_DIR="${SCRIPT_DIR}/build"
GEN_DIR="${BUILD_DIR}/gen"
OBJ_DIR="${BUILD_DIR}/obj"
DEX_DIR="${BUILD_DIR}/dex"
RES_DIR="${SCRIPT_DIR}/res"
DOWNLOADS_DIR="${ROOT_DIR}/downloads"
KEYSTORE="${QUANTRO_KEYSTORE_PATH:-${SCRIPT_DIR}/quantro-release.keystore}"
KEY_ALIAS="${QUANTRO_KEY_ALIAS:-quantro_release}"
: "${QUANTRO_KEY_PASS:?Set the release keystore password}"
if [ ! -s "${KEYSTORE}" ]; then
  echo "The existing Android release keystore is required." >&2
  exit 1
fi

rm -rf "${BUILD_DIR}"
mkdir -p "${GEN_DIR}" "${OBJ_DIR}" "${DEX_DIR}" "${DOWNLOADS_DIR}"

echo "[apk] Generating Quantro Messenger launcher icons..."
python3 - "${RES_DIR}" << 'PYEOF'
import math, os, struct, sys, zlib

res_dir = sys.argv[1]

def write_png(path, w, h, rgba):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    raw = bytearray()
    stride = w * 4
    for y in range(h):
        raw.append(0)
        raw.extend(rgba[y * stride:(y + 1) * stride])
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xffffffff)
    sig = b"\x89PNG\r\n\x1a\n"
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw), 9)
    with open(path, "wb") as f:
        f.write(sig + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b""))

def render_icon(size):
    buf = bytearray(size * size * 4)
    cx = cy = size * 0.5
    rad = size * 0.44
    corner = size * 0.23
    ring_r = size * 0.24
    ring_w = size * 0.085
    tail_w = size * 0.085
    cos_a = math.cos(math.radians(24))
    sin_a = math.sin(math.radians(24))

    for y in range(size):
        for x in range(size):
            px, py = x + 0.5, y + 0.5
            # Rounded square SDF
            qx = abs(px - cx) - (rad - corner)
            qy = abs(py - cy) - (rad - corner)
            sdf_bg = math.hypot(max(qx, 0.0), max(qy, 0.0)) + min(max(qx, qy), 0.0) - corner
            if sdf_bg > 1.0:
                continue
            alpha_bg = max(0.0, min(1.0, 0.5 - sdf_bg))
            t = (px + py) / (2.0 * size)
            r = 10 + t * (23 - 10)
            g = 11 + t * (32 - 11)
            b = 14 + t * (51 - 14)

            # Tilted quantum orbit ellipse
            dx, dy = px - cx, py - cy
            ex = dx * cos_a - dy * sin_a
            ey = dx * sin_a + dy * cos_a
            ea, eb = size * 0.36, size * 0.14
            ell_val = math.hypot(ex / ea, ey / eb)
            ell_dist = abs(ell_val - 1.0) * eb
            if ell_dist < size * 0.032:
                cov = max(0.0, min(1.0, (size * 0.032 - ell_dist) / 1.5)) * 0.65
                r = r * (1 - cov) + 148 * cov
                g = g * (1 - cov) + 163 * cov
                b = b * (1 - cov) + 184 * cov

            # Main Q circle (#5b8cff)
            d_ring = abs(math.hypot(dx, dy) - ring_r)
            if d_ring < ring_w * 0.55:
                cov = max(0.0, min(1.0, (ring_w * 0.55 - d_ring) / 1.4))
                r = r * (1 - cov) + 91 * cov
                g = g * (1 - cov) + 140 * cov
                b = b * (1 - cov) + 255 * cov

            # Q tail segment from (0.60, 0.60) to (0.75, 0.75)
            x1, y1 = size * 0.60, size * 0.60
            x2, y2 = size * 0.75, size * 0.75
            vx, vy = x2 - x1, y2 - y1
            wx, wy = px - x1, py - y1
            proj = max(0.0, min(1.0, (wx * vx + wy * vy) / (vx * vx + vy * vy)))
            d_tail = math.hypot(px - (x1 + proj * vx), py - (y1 + proj * vy))
            if d_tail < tail_w * 0.55:
                cov = max(0.0, min(1.0, (tail_w * 0.55 - d_tail) / 1.4))
                r = r * (1 - cov) + 91 * cov
                g = g * (1 - cov) + 140 * cov
                b = b * (1 - cov) + 255 * cov

            idx = (y * size + x) * 4
            buf[idx] = int(max(0, min(255, r)))
            buf[idx + 1] = int(max(0, min(255, g)))
            buf[idx + 2] = int(max(0, min(255, b)))
            buf[idx + 3] = int(max(0, min(255, alpha_bg * 255)))
    return buf

for folder, sz in [
    ("mipmap-mdpi", 48),
    ("mipmap-hdpi", 72),
    ("mipmap-xhdpi", 96),
    ("mipmap-xxhdpi", 144),
    ("mipmap-xxxhdpi", 192),
]:
    write_png(os.path.join(res_dir, folder, "ic_launcher.png"), sz, sz, render_icon(sz))
print("[apk] Generated launcher icons for mdpi..xxxhdpi")
PYEOF

echo "[apk] Compiling resources..."
if "${BUILD_TOOLS}/aapt2" version >/dev/null 2>&1; then
  "${BUILD_TOOLS}/aapt2" compile --dir "${RES_DIR}" -o "${BUILD_DIR}/compiled_res.zip"
  "${BUILD_TOOLS}/aapt2" link \
    -o "${BUILD_DIR}/unaligned.apk" \
    -I "${ANDROID_JAR}" \
    --manifest "${SCRIPT_DIR}/AndroidManifest.xml" \
    --java "${GEN_DIR}" \
    --min-sdk-version 26 \
    --target-sdk-version 34 \
    --version-code "${VERSION_CODE}" \
    --version-name "${VERSION_NAME}" \
    "${BUILD_DIR}/compiled_res.zip"
elif command -v aapt >/dev/null 2>&1; then
  aapt package -f -m \
    -J "${GEN_DIR}" \
    -M "${SCRIPT_DIR}/AndroidManifest.xml" \
    -S "${RES_DIR}" \
    -I "${ANDROID_JAR}" \
    --min-sdk-version 26 \
    --target-sdk-version 34 \
    --version-code "${VERSION_CODE}" \
    --version-name "${VERSION_NAME}" \
    -F "${BUILD_DIR}/unaligned.apk"
else
  echo "[apk] ERROR: Neither working aapt2 nor aapt found!" >&2
  exit 1
fi

echo "[apk] Compiling Java sources..."
find "${SCRIPT_DIR}/src" "${GEN_DIR}" -name "*.java" > "${BUILD_DIR}/sources.list"
javac --release 11 -encoding UTF-8 \
  -classpath "${ANDROID_JAR}" \
  -d "${OBJ_DIR}" \
  @"${BUILD_DIR}/sources.list"

echo "[apk] Converting bytecode to DEX with d8..."
find "${OBJ_DIR}" -name "*.class" > "${BUILD_DIR}/classes.list"
"${BUILD_TOOLS}/d8" \
  --min-api 26 \
  --lib "${ANDROID_JAR}" \
  --output "${DEX_DIR}" \
  $(cat "${BUILD_DIR}/classes.list")

echo "[apk] Packaging classes.dex into APK..."
(cd "${DEX_DIR}" && zip -q -u "${BUILD_DIR}/unaligned.apk" classes.dex)

echo "[apk] Aligning APK..."
ZIPALIGN_BIN="${BUILD_TOOLS}/zipalign"
if ! ("${ZIPALIGN_BIN}" 2>&1 || true) | grep -qi "Zip alignment"; then
  ZIPALIGN_BIN="$(command -v zipalign)"
fi
"${ZIPALIGN_BIN}" -f -p 4 "${BUILD_DIR}/unaligned.apk" "${BUILD_DIR}/aligned.apk"

OUT_VER_APK="${DOWNLOADS_DIR}/quantro-messenger-v${VERSION_NAME}.apk"
OUT_LATEST_APK="${DOWNLOADS_DIR}/quantro-messenger-latest.apk"

echo "[apk] Signing APK with apksigner..."
"${BUILD_TOOLS}/apksigner" sign \
  --ks "${KEYSTORE}" \
  --ks-key-alias "${KEY_ALIAS}" \
  --ks-pass env:QUANTRO_KEY_PASS \
  --key-pass env:QUANTRO_KEY_PASS \
  --v4-signing-enabled false \
  --out "${BUILD_DIR}/candidate.apk" \
  "${BUILD_DIR}/aligned.apk"

signer_digest() {
  "${BUILD_TOOLS}/apksigner" verify --print-certs "$1" |
    awk '/^Signer #1 certificate SHA-256 digest:/ {print $NF}'
}
previous="$(signer_digest "${OUT_LATEST_APK}")"
candidate="$(signer_digest "${BUILD_DIR}/candidate.apk")"
if [[ ! "$previous" =~ ^[[:xdigit:]]{64}$ || "$previous" != "$candidate" ]]; then
  echo "Android release certificate mismatch. Existing artifacts preserved." >&2
  exit 1
fi
cp "${BUILD_DIR}/candidate.apk" "${OUT_VER_APK}"
cp "${OUT_VER_APK}" "${OUT_LATEST_APK}"

SHA_HASH="$(sha256sum "${OUT_VER_APK}" | awk '{print $1}')"
APK_SIZE="$(stat -c%s "${OUT_VER_APK}")"
printf "%s  quantro-messenger-v%s.apk\n%s  quantro-messenger-latest.apk\n" "${SHA_HASH}" "${VERSION_NAME}" "${SHA_HASH}" > "${DOWNLOADS_DIR}/SHA256SUMS.txt"

python3 - "${ROOT_DIR}/releases/latest.json" "${VERSION_NAME}" "${VERSION_CODE}" "${APK_SIZE}" "${SHA_HASH}" << 'PYMETA'
import json, os, subprocess, sys
manifest_path, ver, code, size_str, sha = sys.argv[1:6]
size_bytes = int(size_str)
size_label = f"{size_bytes / 1024:.1f} KB" if size_bytes < 1024 * 1024 else f"{size_bytes / (1024 * 1024):.2f} MB"
try:
    git_short = subprocess.check_output(["git", "rev-parse", "--short=8", "HEAD"], cwd=os.path.dirname(os.path.dirname(manifest_path)), text=True).strip()
except Exception:
    git_short = ""
if os.path.exists(manifest_path):
    with open(manifest_path, "r", encoding="utf-8") as f:
        data = json.load(f)
else:
    data = {}
data["latest_version"] = ver
data["version_code"] = int(code)
data.setdefault("ota", {})
data["ota"]["version"] = ver
data["ota"]["build_id"] = f"v{ver}-{git_short}" if git_short else f"v{ver}"
data["ota"]["requires_apk_update"] = False
data.setdefault("web", {})
data["web"].setdefault("version", ver)
data.setdefault("apk", {})
data["apk"]["filename"] = f"quantro-messenger-v{ver}.apk"
data["apk"]["url"] = f"/downloads/quantro-messenger-v{ver}.apk"
data["apk"]["latest_url"] = "/downloads/quantro-messenger-latest.apk"
data["apk"]["size_bytes"] = size_bytes
data["apk"]["size_label"] = size_label
data["apk"]["sha256"] = sha
with open(manifest_path, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2, ensure_ascii=False)
    f.write("\n")
print(f"[apk] Synced releases/latest.json -> v{ver} ({size_label}, build={data['ota']['build_id']})")
PYMETA

echo "[apk] SUCCESS: ${OUT_VER_APK} (${APK_SIZE} bytes, sha256=${SHA_HASH})"

cp "$OUT_LATEST_APK" "$OUT_VER_APK" "$DOWNLOADS_DIR/SHA256SUMS.txt" "$ROOT_DIR/tanitim/downloads/"
cp "$ROOT_DIR/releases/latest.json" "$ROOT_DIR/tanitim/downloads/release-manifest.json"
