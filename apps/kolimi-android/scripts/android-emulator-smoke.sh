#!/usr/bin/env bash
# AOSP (no Google APIs) emulator smoke for the Phase A0 Android APK.
# Run by .github/workflows/android-ci.yml on a CI emulator only.
set -euo pipefail

APK="${1:-android-apk/Kolimi-android-debug.apk}"
OUT="smoke"
PACKAGE="dev.kolimi.android"

mkdir -p "$OUT"
test -f "$APK"
adb wait-for-device
adb logcat -c || true

echo "--- packages (must have no GMS / Play Store) ---"
adb shell pm list packages | sort > "$OUT/packages.txt"
head -n 40 "$OUT/packages.txt"
if grep -Eq 'com\.google\.android\.gms|com\.android\.vending' "$OUT/packages.txt"; then
  echo "emulator unexpectedly includes Google Play Services or Play Store" >&2
  exit 1
fi

adb install -r "$APK"
adb shell monkey -p "$PACKAGE" -c android.intent.category.LAUNCHER 1
sleep 5

PID="$(adb shell pidof "$PACKAGE" || true)"
echo "app pid: ${PID:-missing}"
if [ -z "$PID" ]; then
  adb logcat -d > "$OUT/logcat.txt" || true
  tail -n 120 "$OUT/logcat.txt" || true
  echo "Kolimi process is not running after launch" >&2
  exit 1
fi

adb shell dumpsys window > "$OUT/window.txt" || true
if ! grep -E 'mCurrentFocus|mFocusedApp' "$OUT/window.txt" | grep -q "$PACKAGE"; then
  echo "Kolimi is not the focused app" >&2
  grep -E 'mCurrentFocus|mFocusedApp' "$OUT/window.txt" || true
  adb logcat -d > "$OUT/logcat.txt" || true
  exit 1
fi

adb shell uiautomator dump /data/local/tmp/window.xml || true
adb pull /data/local/tmp/window.xml "$OUT/window.xml" || true
if [ ! -s "$OUT/window.xml" ]; then
  echo "uiautomator dump is missing" >&2
  adb logcat -d > "$OUT/logcat.txt" || true
  exit 1
fi
if grep -q 'Kolimi' "$OUT/window.xml"; then
  echo "UI hierarchy shows Kolimi text"
fi
for expected in "TLS: ok" "Keystore: ok (Android Keystore" "Sync job: scheduled (id 1001)"; do
  if ! grep -q "$expected" "$OUT/window.xml"; then
    echo "UI probe missing: $expected" >&2
    cat "$OUT/window.xml" >&2 || true
    exit 1
  fi
done
adb shell screencap -p /data/local/tmp/kolimi.png
adb pull /data/local/tmp/kolimi.png "$OUT/kolimi-a0.png"

# Force-run the A0 JobScheduler job and prove the Java JobService reaches Rust.
if ! adb shell cmd jobscheduler run -f dev.kolimi.android 1001; then
  echo "force-running JobScheduler job 1001 failed" >&2
  adb shell dumpsys jobscheduler > "$OUT/jobscheduler.txt" || true
  exit 1
fi
sleep 2
adb shell dumpsys jobscheduler > "$OUT/jobscheduler.txt" || true
adb logcat -d > "$OUT/logcat.txt" || true
if ! grep -q 'SyncJobService.onStartJob' "$OUT/logcat.txt"; then
  echo "Java JobService did not start" >&2
  tail -n 120 "$OUT/logcat.txt" || true
  exit 1
fi
if ! grep -q 'nativeSyncJobStart' "$OUT/logcat.txt"; then
  echo "JobService did not reach the Rust JNI callback" >&2
  tail -n 120 "$OUT/logcat.txt" || true
  exit 1
fi

if adb logcat -d -b crash | grep -qE 'FATAL EXCEPTION|dev\.kolimi\.android'; then
  echo "crash detected in logcat" >&2
  adb logcat -d -b crash || true
  exit 1
fi

echo "AOSP emulator smoke passed (TLS, Keystore, JobScheduler)"
