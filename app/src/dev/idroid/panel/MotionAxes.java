// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

/**
 * Remaps Android sensor vectors and attitude quaternions from the device's natural sensor
 * frame (Surface.ROTATION_0) into the current display's coordinate frame (x right, y up,
 * z out of the screen).
 *
 * On portrait-natural phones where the activity stays at ROTATION_0 this is the identity.
 * On landscape-natural tablets and foldable inner displays (e.g. Galaxy Z Fold8, #1108),
 * portrait display mode sits at ROTATION_90 or ROTATION_270 relative to the hardware sensor
 * axes; without remapping, gravity points along x instead of y and iOS/iPadOS rotates 90°.
 */
final class MotionAxes {
    static final int ROTATION_0 = 0, ROTATION_90 = 1, ROTATION_180 = 2, ROTATION_270 = 3;
    private static final float INV_SQRT2 = 0.70710678f;

    static final int IDLE_US = 200_000;
    private static final long FRESH_NS = 250_000_000L;  // Device motion FastPath in iokit.cpp.
    // Leave headroom inside FastPath's 250 ms window for jitter and delivery latency.
    private static final long FRESH_LIMIT_NS = FRESH_NS - 20_000_000L;
    // Brief wait for a trailing raw accelerometer callback at idle rates.
    static final long COALESCE_NS = 20_000_000L;

    private MotionAxes() { }

    static int portraitRotation(int physicalWidth, int physicalHeight) {
        return physicalWidth > physicalHeight ? ROTATION_270 : ROTATION_0;
    }

    /** Screen-frame X component from natural sensor (x, y) at `rotation` (Surface.ROTATION_*). */
    static float remapX(int rotation, float x, float y) {
        switch (rotation) {
            case ROTATION_90:  return -y;
            case ROTATION_180: return -x;
            case ROTATION_270: return y;
            default:           return x;
        }
    }

    /** Screen-frame Y component from natural sensor (x, y) at `rotation` (Surface.ROTATION_*). */
    static float remapY(int rotation, float x, float y) {
        switch (rotation) {
            case ROTATION_90:  return x;
            case ROTATION_180: return -y;
            case ROTATION_270: return -x;
            default:           return y;
        }
    }

    /**
     * Remaps a unit attitude quaternion `q` (Android's [w, x, y, z] order, mapping natural
     * device vectors into world space) into screen-frame attitude `out` ([x, y, z, w] order,
     * as CoreMotion's CMQuaternion carries it): R_screen = R_device * R_z(-rotation).
     */
    static void remapQuaternion(int rotation, float[] q, float[] out) {
        float w = q[0], x = q[1], y = q[2], z = q[3];
        switch (rotation) {
            case ROTATION_90:  // right-multiply by q_z(-90°) = (c, 0, 0, -c)
                out[0] = (x - y) * INV_SQRT2;
                out[1] = (y + x) * INV_SQRT2;
                out[2] = (z - w) * INV_SQRT2;
                out[3] = (w + z) * INV_SQRT2;
                break;
            case ROTATION_180:  // right-multiply by q_z(180°) = (0, 0, 0, 1)
                out[0] = y;
                out[1] = -x;
                out[2] = w;
                out[3] = -z;
                break;
            case ROTATION_270:  // right-multiply by q_z(+90°) = (c, 0, 0, +c)
                out[0] = (x + y) * INV_SQRT2;
                out[1] = (y - x) * INV_SQRT2;
                out[2] = (z + w) * INV_SQRT2;
                out[3] = (w - z) * INV_SQRT2;
                break;
            default:
                out[0] = x;
                out[1] = y;
                out[2] = z;
                out[3] = w;
                break;
        }
    }

    // Display turns don't change Z or the length of gravity in the screen plane.
    static int flatFromGravity(float[] v, float g, int held) {
        float xy2 = v[0] * v[0] + v[1] * v[1], z2 = v[2] * v[2];
        float total = xy2 + z2;
        if (total < 0.64f * g * g || total > 1.44f * g * g) return held;
        if (xy2 > 0.25f * total) return 0;
        if (z2 > 0.81f * total) return v[2] > 0 ? 5 : 6;
        return held;
    }

    /**
     * Converts a screen-frame attitude quaternion `enu` ([x, y, z, w] in Android's ENU world
     * frame: +X East, +Y North, +Z Up) into iOS's 9-axis compass reference frame `nwu`
     * ([x, y, z, w] in NWU: +X Magnetic North, +Y West, +Z Up): q_nwu = q_z(-90°) * q_enu.
     */
    static void enuToNwuQuaternion(float[] enu, float[] nwu) {
        float x = enu[0], y = enu[1], z = enu[2], w = enu[3];
        nwu[0] = (x + y) * INV_SQRT2;
        nwu[1] = (y - x) * INV_SQRT2;
        nwu[2] = (z - w) * INV_SQRT2;
        nwu[3] = (w + z) * INV_SQRT2;
    }

    /**
     * Tilt-compensated magnetic heading in degrees [0, 360) clockwise from Magnetic North,
     * derived from screen-frame ENU attitude `enu` ([x, y, z, w]). Uses screen +Y (top edge)
     * when held flat or tilted, smoothly blending to -Z (back camera sightline) as the phone
     * approaches upright portrait so vertical viewing never hits gimbal lock.
     */
    static float headingFromEnuQuaternion(float[] enu) {
        float x = enu[0], y = enu[1], z = enu[2], w = enu[3];
        // Column 1 of R(q_enu): screen +Y in ENU (East, North, Up).
        float ry0 = 2f * (x * y - w * z);
        float ry1 = 1f - 2f * (x * x + z * z);
        float ry2 = 2f * (y * z + w * x);
        // Column 2 of R(q_enu): screen +Z in ENU (East, North).
        float rz0 = 2f * (x * z + w * y);
        float rz1 = 2f * (y * z - w * x);

        float east = ry0, north = ry1;
        if (ry2 > 0.7f) {
            float t = Math.min(1f, (ry2 - 0.7f) / 0.25f);
            east = (1f - t) * ry0 + t * (-rz0);
            north = (1f - t) * ry1 + t * (-rz1);
        } else if (ry2 < -0.7f) {
            float t = Math.min(1f, (-ry2 - 0.7f) / 0.25f);
            east = (1f - t) * ry0 + t * rz0;
            north = (1f - t) * ry1 + t * rz1;
        }
        if (Math.hypot(east, north) < 1e-5) return 0f;
        float deg = (float) Math.toDegrees(Math.atan2(east, north));
        return deg < 0f ? deg + 360f : (deg >= 360f ? deg - 360f : deg);
    }

    static boolean keepFresh(int us) {
        return us >= IDLE_US && us * 1000L < FRESH_NS;
    }

    // Some unbatched linear sensors run at 50 Hz even when iOS asks for 5 Hz.
    static boolean useRaw(int us, int linearMaxUs, int accelMaxUs) {
        return keepFresh(us) && linearMaxUs > 0
                && linearMaxUs <= us / 2 && accelMaxUs >= us;
    }

    static int batchLatencyUs(int us, int maxDelayUs, int fifo) {
        // Only delay a sensor that can actually collect multiple samples in the FIFO.
        return us >= IDLE_US && fifo > 1 && maxDelayUs > 0 && maxDelayUs <= 100_000 ? 100_000 : 0;
    }

    static final class RateGate {
        private long previous, sent = -1, recentStep;

        boolean accept(long ns, int us) {
            if (us == 0) return false;
            if (us < IDLE_US) return true;
            long step = ns - previous, elapsed = ns - sent;
            previous = ns;
            long period = us * 1000L;
            if (sent >= 0 && step >= 0) {
                // Choose the nearest sample, keeping a jitter margin inside FastPath's freshness limit.
                boolean fresh = period >= FRESH_NS;
                if (!fresh) {
                    long capped = Math.min(step, period);
                    recentStep = Math.max(capped, recentStep - (recentStep >>> 3));
                    fresh = elapsed < FRESH_LIMIT_NS - recentStep - recentStep / 4;
                }
                if (elapsed < period - step / 2 && fresh) return false;
            } else {
                recentStep = 0;
            }
            sent = ns;
            return true;
        }

        long sentTime() {
            return sent;
        }

        void markSent(long ns) {
            sent = ns;
            previous = ns;
            recentStep = 0;
        }
    }

    static final class RawAcceleration {
        private static final int RAW_SLOTS = 16;
        private final float[] previous = new float[4], result = new float[3];
        // Keep recent readings so multiple accel callbacks arriving ahead of attitude do not drop one.
        private final float[][] raws = new float[RAW_SLOTS][3];
        private final long[] rawTimes = new long[RAW_SLOTS];
        private long previousTime = -1, lastConsumedTime = -1;
        private int head = RAW_SLOTS - 1;

        RawAcceleration() {
            java.util.Arrays.fill(rawTimes, -1L);
        }

        void record(long at, float[] values) {
            if (at < 0) return;
            if (rawTimes[head] != at) head = (head + 1) % RAW_SLOTS;
            System.arraycopy(values, 0, raws[head], 0, 3);
            rawTimes[head] = at;
        }

        boolean hasUsable(long ns, long maxAfterNs) {
            return findSlot(ns, maxAfterNs) >= 0;
        }

        float[] sample(long ns, float[] q, float g) {
            return sample(ns, q, g, 0);
        }

        float[] sample(long ns, float[] q, float g, long maxAfterNs) {
            if (previousTime >= 0 && ns < previousTime) return null;
            int slot = findSlot(ns, maxAfterNs);
            float[] acceleration = null;
            if (slot >= 0) {
                float[] raw = raws[slot];
                long at = rawTimes[slot];
                boolean ok;
                if (at >= ns) {
                    ok = userAcceleration(q, q, 1, raw, g, result);
                } else {
                    float fraction = (float) (at - previousTime) / (ns - previousTime);
                    ok = userAcceleration(previous, q, fraction, raw, g, result);
                }
                if (ok) {
                    acceleration = result;
                    lastConsumedTime = at;
                }
            }
            System.arraycopy(q, 0, previous, 0, 4);
            previousTime = ns;
            return acceleration;
        }

        private int findSlot(long ns, long maxAfterNs) {
            if (previousTime >= 0 && ns < previousTime) return -1;
            long span = ns - previousTime;
            int bestBefore = -1, bestAfter = -1;
            long bestBeforeTime = -1, bestAfterTime = Long.MAX_VALUE;
            for (int i = 0; i < RAW_SLOTS; i++) {
                int slot = (head + 1 + i) % RAW_SLOTS;
                long t = rawTimes[slot];
                if (t < 0 || t <= lastConsumedTime) continue;
                if (t == ns || (previousTime >= 0 && t > previousTime && t < ns && span < FRESH_NS)) {
                    if (t >= bestBeforeTime) {
                        bestBefore = slot;
                        bestBeforeTime = t;
                    }
                } else if (maxAfterNs > 0 && t > ns && t - ns <= maxAfterNs && t < bestAfterTime) {
                    bestAfter = slot;
                    bestAfterTime = t;
                }
            }
            return bestBefore >= 0 ? bestBefore : bestAfter;
        }
    }

    /**
     * Paces idle device motion against FastPath's 250 ms freshness window: retains the latest
     * suppressed attitude in case a faster Android client unregisters mid-period, and briefly
     * coalesces an accepted attitude when its raw accelerometer callback trails behind it.
     */
    static final class MotionPacer {
        interface Callback {
            void emit(long ns, float[] quaternion, float[] rawAcceleration);
            void scheduleFlush(long delayMs);
            void cancelFlush();
            void scheduleCoalesce(long delayMs);
            void cancelCoalesce();
        }

        private final int us;
        private final boolean keepFresh;
        private final RawAcceleration raw;
        private final Callback callback;
        private final RateGate gate = new RateGate();
        private final float[] suppressedQ = new float[4], deferredQ = new float[4];
        private long lastAttitudeNs = -1, lastSentNs = -1, suppressedNs, deferredNs;
        private boolean hasSuppressed, flushArmed, hasDeferred, coalesceArmed;

        MotionPacer(int us, RawAcceleration raw, Callback callback) {
            this.us = us;
            this.keepFresh = keepFresh(us);
            this.raw = raw;
            this.callback = callback;
        }

        boolean usesRaw() {
            return raw != null;
        }

        void onAttitude(long ns, long nowNs, float[] quaternion, float g) {
            if (us == 0 || ns < 0 || (lastAttitudeNs >= 0 && ns <= lastAttitudeNs)) return;
            lastAttitudeNs = ns;
            if (!gate.accept(ns, us)) {
                if (!keepFresh || gate.sentTime() < 0 || ns + FRESH_NS <= nowNs) return;
                suppressedNs = ns;
                System.arraycopy(quaternion, 0, suppressedQ, 0, 4);
                hasSuppressed = true;
                if (!flushArmed) {
                    long delayNs = Math.min(FRESH_LIMIT_NS, gate.sentTime() + FRESH_LIMIT_NS - nowNs);
                    long delayMs = delayNs / 1_000_000L;
                    if (delayMs <= 0) {
                        flushSuppressed(g);
                    } else {
                        flushArmed = true;
                        callback.scheduleFlush(delayMs);
                    }
                }
                return;
            }
            clearSuppressed();
            if (hasDeferred) emitDeferred(g);
            if (raw != null && !raw.hasUsable(ns, COALESCE_NS)) {
                long budgetNs = lastSentNs >= 0
                        ? Math.min(COALESCE_NS, lastSentNs + FRESH_LIMIT_NS - nowNs)
                        : COALESCE_NS;
                long delayMs = budgetNs / 1_000_000L;
                if (delayMs > 0) {
                    deferredNs = ns;
                    System.arraycopy(quaternion, 0, deferredQ, 0, 4);
                    hasDeferred = true;
                    coalesceArmed = true;
                    callback.scheduleCoalesce(delayMs);
                    return;
                }
            }
            emitNow(ns, quaternion, g);
        }

        void onRawAcceleration(long at, float[] values, float g) {
            if (raw == null) return;
            raw.record(at, values);
            if (hasDeferred && raw.hasUsable(deferredNs, COALESCE_NS)) {
                emitDeferred(g);
            }
        }

        void onCoalesceTimeout(float g) {
            coalesceArmed = false;
            if (hasDeferred) emitDeferred(g);
        }

        void onFlushTimeout(float g) {
            flushArmed = false;
            flushSuppressed(g);
        }

        void cancel() {
            clearSuppressed();
            clearDeferred();
        }

        private void flushSuppressed(float g) {
            if (hasDeferred) emitDeferred(g);
            if (!hasSuppressed) return;
            hasSuppressed = false;
            long ns = suppressedNs;
            gate.markSent(ns);
            emitNow(ns, suppressedQ, g);
        }

        private void emitDeferred(float g) {
            clearDeferred();
            emitNow(deferredNs, deferredQ, g);
        }

        private void emitNow(long ns, float[] quaternion, float g) {
            float[] acceleration = raw == null ? null : raw.sample(ns, quaternion, g, COALESCE_NS);
            lastSentNs = ns;
            callback.emit(ns, quaternion, acceleration);
        }

        private void clearSuppressed() {
            hasSuppressed = false;
            if (flushArmed) {
                flushArmed = false;
                callback.cancelFlush();
            }
        }

        private void clearDeferred() {
            hasDeferred = false;
            if (coalesceArmed) {
                coalesceArmed = false;
                callback.cancelCoalesce();
            }
        }
    }

    // Interpolate attitude at the accelerometer timestamp rather than extrapolating
    // a single gyro reading over a whole turn. q and -q describe the same attitude.
    static boolean userAcceleration(float[] before, float[] after, float fraction,
                                    float[] raw, float g, float[] out) {
        float dot = 0;
        for (int i = 0; i < 4; i++) dot += before[i] * after[i];
        float a = 1 - fraction, b = dot < 0 ? -fraction : fraction;
        float w = a * before[0] + b * after[0], x = a * before[1] + b * after[1];
        float y = a * before[2] + b * after[2], z = a * before[3] + b * after[3];
        // World +Z in natural device axes, minus Android's proper acceleration in g.
        float scale = 2 / (w * w + x * x + y * y + z * z);
        if (!Float.isFinite(scale)) return false;
        out[0] = scale * (x * z - w * y) - raw[0] / g;
        out[1] = scale * (y * z + w * x) - raw[1] / g;
        out[2] = 1 - scale * (x * x + y * y) - raw[2] / g;
        return true;
    }

    /**
     * Preserves valid non-negative Android speed measurements (m/s); returns -1 when speed is
     * absent or invalid.
     */
    static float filterSpeed(boolean hasSpeed, float speedMetersPerSec) {
        if (!hasSpeed || !(speedMetersPerSec >= 0f) || !Float.isFinite(speedMetersPerSec)) return -1f;
        return speedMetersPerSec;
    }

    /**
     * Emits GNSS course (degrees [0, 360) clockwise from True North) only while moving at
     * >= 1.0 m/s (~3.6 km/h). Android fused/GPS providers keep hasBearing() == true with stale
     * or noisy bearings when standing still, which causes map apps (e.g. Amap 2D/3D) to fight
     * compass heading 4 times per second.
     */
    static float filterCourse(boolean hasBearing, float bearingDeg, boolean hasSpeed, float speedMetersPerSec) {
        if (!hasBearing || !hasSpeed || !(speedMetersPerSec >= 1.0f) || !Float.isFinite(bearingDeg)) {
            return -1f;
        }
        float c = bearingDeg % 360f;
        return c < 0f ? c + 360f : (c >= 360f ? 0f : c);
    }

    /**
     * Computes iOS compass calibration level (0 = suppress, 2 = low, 4 = medium, 5 = high) and
     * heading accuracy in degrees. Uses calibrated TYPE_MAGNETIC_FIELD accuracy when available;
     * never promotes an uncalibrated magnetometer's default HIGH status to calibrated when the
     * rotation vector lacks a heading accuracy estimate (headingAccuracyRad <= 0).
     */
    static int compassCalibration(int magAccuracy, boolean fromCalibratedMag,
                                  int rotationAccuracy, float headingAccuracyRad,
                                  float[] outAccDeg) {
        if (rotationAccuracy <= 0) return 0;
        if (Float.isFinite(headingAccuracyRad) && headingAccuracyRad > 0f) {
            float estDeg = (float) Math.toDegrees(headingAccuracyRad);
            if (estDeg > 90f) return 0;
            if (fromCalibratedMag && magAccuracy <= 0) return 0;
            float accDeg = Math.max(10f, estDeg);
            outAccDeg[0] = accDeg;
            return accDeg <= 15f ? 5 : (accDeg <= 25f ? 4 : 2);
        }
        if (!fromCalibratedMag || magAccuracy <= 0) return 0;
        int calLevel = magAccuracy >= 3 ? 5 : (magAccuracy == 2 ? 4 : 2);
        outAccDeg[0] = calLevel == 5 ? 10f : (calLevel == 4 ? 15f : 25f);
        return calLevel;
    }

    /**
     * Same gating as {@link #compassCalibration} with a startup fallback on phones whose
     * TYPE_ROTATION_VECTOR omits values[4] or reports -1.0 rad (e.g. Xiaomi 17) during the
     * brief window before TYPE_MAGNETIC_FIELD delivers its first accuracy callback (!calMagSeen).
     * Never overrides an explicit unreliable calibrated magnetometer (calMagSeen && magAccuracy <= 0)
     * and never promotes devices without a calibrated magnetometer (!fromCalibratedMag).
     */
    static int compassCalibration(int magAccuracy, boolean fromCalibratedMag,
                                  int rotationAccuracy, float headingAccuracyRad,
                                  boolean calMagSeen, float[] outAccDeg) {
        int calLevel = compassCalibration(
                magAccuracy, fromCalibratedMag, rotationAccuracy, headingAccuracyRad, outAccDeg);
        if (calLevel > 0) return calLevel;
        if (rotationAccuracy < 2 || !fromCalibratedMag || calMagSeen) return 0;
        if (Float.isFinite(headingAccuracyRad) && headingAccuracyRad > 0f) return 0;
        outAccDeg[0] = rotationAccuracy >= 3 ? 15f : 25f;
        return rotationAccuracy >= 3 ? 4 : 2;
    }
}
