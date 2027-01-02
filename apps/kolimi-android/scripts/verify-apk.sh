#!/usr/bin/env bash
# Verify a Kolimi Android APK against the package, manifest, ABI, no-GMS and
# signing contract. Used by CI on the debug smoke APK and by the release
# workflow on every signed release APK.
set -euo pipefail

fail() {
  echo "verify-apk: $*" >&2
  exit 1
}

usage() {
  echo "usage: $0 <apk> --abis <abi,abi> [--version <version>] [--build <code>] [--require-release-signature] [--manifest-out <file>]" >&2
}

APK="${1:-}"
if [ -z "$APK" ]; then
  usage
  exit 2
fi
shift

ABIS=""
VERSION=""
BUILD=""
REQUIRE_RELEASE_SIGNATURE=0
MANIFEST_OUT=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --abis)
      [ "$#" -ge 2 ] || { usage; exit 2; }
      ABIS="$2"
      shift 2
      ;;
    --version)
      [ "$#" -ge 2 ] || { usage; exit 2; }
      VERSION="$2"
      shift 2
      ;;
    --build)
      [ "$#" -ge 2 ] || { usage; exit 2; }
      BUILD="$2"
      shift 2
      ;;
    --require-release-signature)
      REQUIRE_RELEASE_SIGNATURE=1
      shift
      ;;
    --manifest-out)
      [ "$#" -ge 2 ] || { usage; exit 2; }
      MANIFEST_OUT="$2"
      shift 2
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      fail "unknown argument: $1"
      ;;
  esac
done

[ -n "$ABIS" ] || fail "--abis is required"
[ -f "$APK" ] || fail "APK not found: $APK"

SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [ -z "$SDK" ]; then
  for candidate in "$HOME/Android/Sdk" /usr/local/lib/android/sdk; do
    if [ -d "$candidate" ]; then
      SDK="$candidate"
      break
    fi
  done
fi
[ -n "$SDK" ] && [ -d "$SDK" ] || fail "Android SDK not found (set ANDROID_HOME or ANDROID_SDK_ROOT)"

BUILD_TOOLS="$SDK/build-tools/35.0.1"
if [ ! -x "$BUILD_TOOLS/aapt2" ] || [ ! -x "$BUILD_TOOLS/apksigner" ]; then
  BUILD_TOOLS="$(find "$SDK/build-tools" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)"
fi
AAPT2="$BUILD_TOOLS/aapt2"
APKSIGNER="$BUILD_TOOLS/apksigner"
[ -x "$AAPT2" ] || fail "aapt2 not found in $SDK/build-tools"
[ -x "$APKSIGNER" ] || fail "apksigner not found in $SDK/build-tools"

TMP="$(mktemp -d "${RUNNER_TEMP:-/tmp}/kolimi-verify.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

echo "APK: $APK ($(du -h "$APK" | cut -f1))"

# --- Package metadata (aapt2 badging) ---
BADGING="$("$AAPT2" dump badging "$APK")"
printf '%s\n' "$BADGING" | head -n 12

grep -q "^package: name='dev.kolimi.android'" <<<"$BADGING" ||
  fail "unexpected package id (want dev.kolimi.android)"
grep -q "minSdkVersion:'26'" <<<"$BADGING" || fail "minSdkVersion is not 26"
grep -q "targetSdkVersion:'36'" <<<"$BADGING" || fail "targetSdkVersion is not 36"
grep -q "application-label:'Kolimi'" <<<"$BADGING" || fail "application label is not Kolimi"
if [ -n "$VERSION" ]; then
  grep -Fq "versionName='$VERSION'" <<<"$BADGING" ||
    fail "versionName is not $VERSION"
fi
if [ -n "$BUILD" ]; then
  grep -Fq "versionCode='$BUILD'" <<<"$BADGING" ||
    fail "versionCode is not $BUILD"
fi

# --- Manifest checks ---
MANIFEST="$TMP/AndroidManifest.txt"
"$AAPT2" dump xmltree --file AndroidManifest.xml "$APK" >"$MANIFEST"
if [ -n "$MANIFEST_OUT" ]; then
  mkdir -p "$(dirname "$MANIFEST_OUT")"
  cp "$MANIFEST" "$MANIFEST_OUT"
fi

if grep -Eiq 'com\.google\.android\.gms|com\.google\.firebase|com\.google\.android\.c2dm|com\.google\.android\.play|com\.android\.vending|com\.google\.android\.gms\.permission\.AD_ID' "$MANIFEST"; then
  fail "forbidden Google Play Services entry in AndroidManifest.xml"
fi
grep -q 'dev\.kolimi\.android' "$MANIFEST" || fail "manifest missing dev.kolimi.android"
grep -q 'dev\.kolimi\.android\.glue\.SyncJobService' "$MANIFEST" ||
  fail "manifest missing SyncJobService"
grep -q 'android\.permission\.BIND_JOB_SERVICE' "$MANIFEST" ||
  fail "manifest missing BIND_JOB_SERVICE permission"
grep -q 'android\.permission\.INTERNET' "$MANIFEST" ||
  fail "manifest missing INTERNET permission"
grep -Eq ':label\([^)]*\)="Kolimi"' "$MANIFEST" || fail "manifest label is not Kolimi"
grep -Eq ':icon\([^)]*\)=@' "$MANIFEST" || fail "manifest missing app icon"
grep -Eq 'allowBackup(\([^)]*\))?=false' "$MANIFEST" ||
  fail "allowBackup must be false"
if grep -Eq 'usesCleartextTraffic(\([^)]*\))?=true|nsh_dev_network_security|networkSecurityConfig' "$MANIFEST"; then
  fail "cleartext traffic must be disabled"
fi
if grep -Eq 'debuggable(\([^)]*\))?=true' "$MANIFEST"; then
  fail "APK must not be debuggable"
fi

# --- ABI contents ---
ENTRIES="$TMP/entries.txt"
unzip -Z1 "$APK" >"$ENTRIES"

EXPECTED_ABIS="$(printf '%s' "$ABIS" | tr ',' '\n' | sed '/^$/d' | sort -u | tr '\n' ' ' | sed 's/ $//')"
ACTUAL_ABIS="$(sed -n 's#^lib/\([^/]*\)/libnsh\.so$#\1#p' "$ENTRIES" | sort -u | tr '\n' ' ' | sed 's/ $//')"
[ "$ACTUAL_ABIS" = "$EXPECTED_ABIS" ] ||
  fail "ABI set mismatch: expected [$EXPECTED_ABIS], got [$ACTUAL_ABIS]"
UNEXPECTED_LIBS="$(grep '^lib/' "$ENTRIES" | grep -vE '^lib/(arm64-v8a|armeabi-v7a|x86_64)/libnsh\.so$' || true)"
[ -z "$UNEXPECTED_LIBS" ] || fail "unexpected native entries in APK: $UNEXPECTED_LIBS"

# --- DEX and Java glue checks ---
GMS_LITERALS=0
DEX_CLASSES="$TMP/dex-classes.txt"
: >"$DEX_CLASSES"
for dex in $(grep -E '^classes[0-9]*\.dex$' "$ENTRIES" || true); do
  unzip -p "$APK" "$dex" | strings >"$TMP/dex-strings.txt"
  if grep -E 'Lcom/(google/android/gms|google/firebase|google/android/play|android/vending)/|com\.google\.android\.gms\.permission\.AD_ID|com\.google\.firebase|com\.google\.android\.c2dm|com\.google\.android\.play|com\.android\.vending' "$TMP/dex-strings.txt"; then
    fail "forbidden Google Play Services entry in $dex"
  fi
  COUNT="$(grep -cx 'com\.google\.android\.gms' "$TMP/dex-strings.txt" || true)"
  GMS_LITERALS=$((GMS_LITERALS + COUNT))
  cat "$TMP/dex-strings.txt" >>"$DEX_CLASSES"
done
if [ "$GMS_LITERALS" -gt 1 ]; then
  fail "unexpected Google Play Services references in DEX ($GMS_LITERALS literal occurrences)"
fi
if [ "$GMS_LITERALS" -eq 1 ]; then
  # NSH's Android runtime has one benign literal in ViewTypes.java: it skips
  # Play Services packages when checking whether an app can open a file.
  echo "known NSH runtime literal com.google.android.gms (negative Play Services check)"
fi
if grep -Ei 'com/google/android/gms|com/google/firebase|com/google/android/play|com/android/vending' "$ENTRIES"; then
  fail "forbidden Google Play Services class in APK"
fi
for cls in KeystoreBridge SyncScheduler SyncJobService; do
  if ! grep -q "Ldev/kolimi/android/glue/$cls;" "$DEX_CLASSES"; then
    fail "missing Java glue class: $cls"
  fi
done

# --- JNI callback exported by the native library ---
FIRST_ABI="${ACTUAL_ABIS%% *}"
unzip -p "$APK" "lib/$FIRST_ABI/libnsh.so" >"$TMP/libnsh.so"
if ! grep -aq 'Java_dev_kolimi_android_glue_SyncJobService_nativeOnStart' "$TMP/libnsh.so"; then
  fail "missing JNI callback symbol in lib/$FIRST_ABI/libnsh.so"
fi

# --- Signature ---
if ! SIGNATURE="$("$APKSIGNER" verify --verbose --print-certs "$APK" 2>&1)"; then
  printf '%s\n' "$SIGNATURE" >&2
  fail "APK signature verification failed"
fi
printf '%s\n' "$SIGNATURE" | grep -E 'Verifies|Verified using|Signer #1 certificate DN|Signer #1 certificate SHA-256' | head -n 8 || true
if grep -q 'CN=Android Debug' <<<"$SIGNATURE"; then
  if [ "$REQUIRE_RELEASE_SIGNATURE" -eq 1 ]; then
    fail "APK is signed with the Android debug key"
  fi
  echo "note: debug-signed APK (allowed only for CI smoke tests)"
fi

echo "verify-apk: OK ($APK)"
