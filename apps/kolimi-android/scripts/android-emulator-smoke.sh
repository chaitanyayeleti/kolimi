#!/usr/bin/env bash
# AOSP (no Google APIs) emulator smoke for the Android APK (A0 pipeline + A3 app).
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
for expected in "Connect your self-hosted server" "Server URL" "Username" "Sign in"; do
  if ! grep -q "$expected" "$OUT/window.xml"; then
    echo "onboarding UI missing: $expected" >&2
    cat "$OUT/window.xml" >&2 || true
    exit 1
  fi
done
adb shell screencap -p /data/local/tmp/kolimi.png
adb pull /data/local/tmp/kolimi.png "$OUT/kolimi-a3.png"

# Rotate the emulator and verify the activity survives and still renders.
adb shell settings put system accelerometer_rotation 0
adb shell settings put system user_rotation 1
sleep 2
PID_ROTATED="$(adb shell pidof "$PACKAGE" || true)"
if [ -z "$PID_ROTATED" ]; then
  echo "app process died on rotation" >&2
  exit 1
fi
adb shell uiautomator dump /data/local/tmp/window-rotated.xml || true
adb pull /data/local/tmp/window-rotated.xml "$OUT/window-rotated.xml" || true
if [ ! -s "$OUT/window-rotated.xml" ] || ! grep -q "Connect your self-hosted server" "$OUT/window-rotated.xml"; then
  echo "onboarding UI lost after rotation" >&2
  cat "$OUT/window-rotated.xml" >&2 || true
  exit 1
fi
adb shell settings put system user_rotation 0

# Force-run the A0 JobScheduler job and prove the Java JobService reaches Rust.
if ! adb shell cmd jobscheduler run -f dev.kolimi.android 1001; then
  echo "force-running JobScheduler job 1001 failed" >&2
  adb shell dumpsys jobscheduler > "$OUT/jobscheduler.txt" || true
  exit 1
fi
sleep 2
adb shell dumpsys jobscheduler > "$OUT/jobscheduler.txt" || true
adb logcat -d > "$OUT/logcat.txt" || true
if ! grep -q 'tls=ok (rustls + ring)' "$OUT/logcat.txt"; then
  echo "TLS probe missing in logcat" >&2
  exit 1
fi
if ! grep -q 'keystore=ok (Android Keystore AES-GCM)' "$OUT/logcat.txt"; then
  echo "Keystore probe missing in logcat" >&2
  exit 1
fi
if ! grep -q 'sync_job=scheduled (id 1001)' "$OUT/logcat.txt"; then
  echo "JobScheduler probe missing in logcat" >&2
  exit 1
fi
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
