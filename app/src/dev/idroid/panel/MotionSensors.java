// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;
import android.hardware.Sensor;
import android.hardware.SensorEvent;
import android.hardware.SensorEventListener;
import android.hardware.SensorManager;
import android.hardware.display.DisplayManager;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.SystemClock;
import android.util.Log;
import android.view.Display;
import android.view.Surface;
import android.view.WindowManager;

/**
 * This phone's accelerometer, gyroscope and magnetometer as the iPhone's (kernel/hostlink.h):
 * each is on while iOS wants its samples, at the rate it wants them, and its samples go over the
 * panel link in iOS's terms. Android's and iOS's axes are the same (x to the right, y to the top
 * of the screen, z out of it); Android's accelerometer gives the force that holds the phone up in
 * m/s², iOS's the acceleration in g, the other way round. Gyroscope and magnetometer are the
 * uncalibrated ones where the phone has them: CoreMotion's gyro and magnetometer data are the
 * sensors' own, and its device motion takes the bias out itself.
 *
 * What the iPhone's motion coprocessor works out from them comes from Android's sensor fusion:
 * device motion (attitude from the game rotation vector, with the calibrated gyroscope's rotation
 * rate and the linear acceleration) and which way up the phone is held, from gravity.
 */
final class MotionSensors implements SensorEventListener {
    static final int ACCELEROMETER = 1, GYRO = 2, MAGNETOMETER = 3, DEVICE_MOTION = 4,
            ORIENTATION = PanelOutbox.ORIENTATION, AMBIENT_LIGHT = PanelOutbox.AMBIENT_LIGHT,
            COMPASS_MOTION = PanelOutbox.COMPASS_MOTION;
    // 200 Hz: faster needs HIGH_SAMPLING_RATE_SENSORS (Android 12), and iOS asks 100 at most.
    private static final int FASTEST_US = 5000;
    // Debounce slower non-zero ReportInterval step-downs so brief locationd subscriber bounces
    // (e.g. 60 Hz -> 5 Hz -> 60 Hz during map mode switches) do not reset HAL sensor fusion.
    private static final long RATE_STEPDOWN_DEBOUNCE_MS = 300L;
    private static final float G = SensorManager.GRAVITY_EARTH;

    private final Context context;
    private final SensorManager manager;
    private final DisplayManager displayManager;
    private final PanelLink link;
    private final Sensor[] sensors = new Sensor[4];
    private final MotionAxes.RateGate[] gates = new MotionAxes.RateGate[4];
    private final AmbientLight light;
    private final int[] micros = new int[8];  // what iOS last asked for each; 0: off
    private int appliedCompassUs;
    private final HandlerThread thread = new HandlerThread("motion-sensors");
    private final Handler handler;
    private final DisplayManager.DisplayListener displayListener;
    private final Runnable applyCompassRate = () -> {
        synchronized (MotionSensors.this) {
            applyCompassMotionRateLocked(micros[COMPASS_MOTION]);
        }
    };
    // Read and written on `handler` only.
    private int cachedPortraitRotation = Surface.ROTATION_0;

    MotionSensors(Context context, PanelLink link) {
        this.context = context;
        this.link = link;
        manager = (SensorManager) context.getSystemService(Context.SENSOR_SERVICE);
        displayManager = (DisplayManager) context.getSystemService(Context.DISPLAY_SERVICE);
        sensors[ACCELEROMETER] = manager.getDefaultSensor(Sensor.TYPE_ACCELEROMETER);
        sensors[GYRO] = first(Sensor.TYPE_GYROSCOPE_UNCALIBRATED, Sensor.TYPE_GYROSCOPE);
        sensors[MAGNETOMETER] = first(Sensor.TYPE_MAGNETIC_FIELD_UNCALIBRATED, Sensor.TYPE_MAGNETIC_FIELD);
        rotation = manager.getDefaultSensor(Sensor.TYPE_GAME_ROTATION_VECTOR);
        compassRotation = first(Sensor.TYPE_ROTATION_VECTOR, Sensor.TYPE_GEOMAGNETIC_ROTATION_VECTOR);
        compassCalMag = manager.getDefaultSensor(Sensor.TYPE_MAGNETIC_FIELD);
        compassMag = sensors[MAGNETOMETER];
        rate = manager.getDefaultSensor(Sensor.TYPE_GYROSCOPE);
        userAcceleration = manager.getDefaultSensor(Sensor.TYPE_LINEAR_ACCELERATION);
        gravity = sensors[ACCELEROMETER];
        thread.start();
        handler = new Handler(thread.getLooper());
        light = new AmbientLight(manager, link, handler);
        displayListener = new DisplayManager.DisplayListener() {
            @Override public void onDisplayAdded(int id) { cachedPortraitRotation = readPortraitSensorRotation(); }
            @Override public void onDisplayRemoved(int id) { cachedPortraitRotation = readPortraitSensorRotation(); }
            @Override public void onDisplayChanged(int id) { cachedPortraitRotation = readPortraitSensorRotation(); }
        };
        if (displayManager != null) displayManager.registerDisplayListener(displayListener, handler);
        handler.post(() -> cachedPortraitRotation = readPortraitSensorRotation());
    }

    private Sensor first(int type, int otherwise) {
        Sensor s = manager.getDefaultSensor(type);
        return s != null ? s : manager.getDefaultSensor(otherwise);
    }

    /** iOS wants a sample of `sensor` every `us` microseconds; 0: none. */
    synchronized void rate(int sensor, int us) {
        if (sensor == AMBIENT_LIGHT) {
            light.rate(us);
            return;
        }
        if (sensor < 1 || sensor >= micros.length || micros[sensor] == us) return;
        if (us != 0) refreshDisplayRotation();
        if (sensor == DEVICE_MOTION) {
            if (rotation == null) return;
            if (motion != null) {
                manager.unregisterListener(motion);
                motion.stop();
            }
            micros[sensor] = us;
            motion = us == 0 ? null : new DeviceMotion(Math.max(us, FASTEST_US));
            if (motion != null) motion.start();
        } else if (sensor == COMPASS_MOTION) {
            if (compassRotation == null || compassMag == null) return;
            micros[sensor] = us;
            handler.removeCallbacks(applyCompassRate);
            if (us == 0 || appliedCompassUs == 0 || us <= appliedCompassUs) {
                applyCompassMotionRateLocked(us);
            } else {
                handler.postDelayed(applyCompassRate, RATE_STEPDOWN_DEBOUNCE_MS);
            }
        } else if (sensor == ORIENTATION) {
            if (micros[sensor] != 0 && gravity != null) manager.unregisterListener(orientation, gravity);
            micros[sensor] = us;
            held = 0;
            flatOrientation = 0;
            handler.removeCallbacks(pulseFollowup);
            reportOrientation = false;
            if (us != 0) {
                // Display turns arrive directly. Only face-up/down needs the accelerometer.
                if (gravity != null)
                    manager.registerListener(orientation, gravity, Math.max(us, MotionAxes.IDLE_US), handler);
                if (pendingResync && displayOrientation != 1) {
                    // A resync was requested while ORIENTATION was still off; complete it now
                    // so SpringBoard observes portrait -> displayOrientation.
                    pendingResync = false;
                    pulseOrientation();
                } else {
                    // Ordinary enable or reconnect: report the current orientation directly
                    // without pulsing portrait.
                    int cur = effectiveOrientation();
                    held = cur;
                    link.sensor(System.nanoTime(), ORIENTATION, held, 0, 0);
                }
            }
        } else {
            if (sensors[sensor] == null) return;
            if (micros[sensor] != 0) manager.unregisterListener(this, sensors[sensor]);
            micros[sensor] = us;
            gates[sensor] = us == 0 ? null : new MotionAxes.RateGate();
            if (us != 0) manager.registerListener(this, sensors[sensor], Math.max(us, FASTEST_US), handler);
        }
    }

    private void applyCompassMotionRateLocked(int us) {
        if (compassRotation == null || compassMag == null || appliedCompassUs == us) return;
        if (appliedCompassUs != 0) manager.unregisterListener(compass);
        appliedCompassUs = us;
        if (us == 0) {
            resetCompassStateLocked();
            return;
        }
        int at = Math.max(us, FASTEST_US);
        manager.registerListener(compass, compassRotation, at, handler);
        boolean magOk = manager.registerListener(compass, compassMag, at, handler);
        if (compassCalMag != null && compassCalMag != compassMag) {
            compassCalMagRegistered = manager.registerListener(compass, compassCalMag, at, handler);
        } else {
            compassCalMagRegistered = compassCalMag != null && magOk;
        }
        if (rate != null) manager.registerListener(compass, rate, at, handler);
        if (userAcceleration != null) manager.registerListener(compass, userAcceleration, at, handler);
    }

    private void resetCompassStateLocked() {
        hasCompassMag = false;
        hasCompassCalMag = false;
        compassCalMagRegistered = false;
        compassCalMagAccuracy = SensorManager.SENSOR_STATUS_NO_CONTACT;
        compassRotationAccuracy = SensorManager.SENSOR_STATUS_NO_CONTACT;
    }

    /** Refresh cached portrait sensor rotation (e.g. when the activity moves between displays). */
    void refreshDisplayRotation() {
        handler.post(() -> cachedPortraitRotation = readPortraitSensorRotation());
    }

    /** All off: the link is gone (a new one says again what it wants). */
    synchronized void off() {
        handler.removeCallbacks(applyCompassRate);
        manager.unregisterListener(this);
        if (motion != null) {
            manager.unregisterListener(motion);
            motion.stop();
        }
        motion = null;
        java.util.Arrays.fill(gates, null);
        manager.unregisterListener(compass);
        manager.unregisterListener(orientation);
        light.off();
        appliedCompassUs = 0;
        resetCompassStateLocked();
        handler.removeCallbacks(pulseFollowup);
        java.util.Arrays.fill(micros, 0);
        flatOrientation = 0;
        pendingResync = false;
        reportOrientation = false;
    }

    void quit() {
        off();
        if (displayManager != null) displayManager.unregisterDisplayListener(displayListener);
        thread.quitSafely();
    }

    static Display currentDisplay(Context context) {
        Display d = null;
        if (Build.VERSION.SDK_INT >= 30) {
            try {
                d = context.getDisplay();
            } catch (UnsupportedOperationException ignored) {
                // Non-visual context; fall back to the default display below.
            }
        }
        if (d == null) {
            WindowManager wm = (WindowManager) context.getSystemService(Context.WINDOW_SERVICE);
            if (wm != null) d = wm.getDefaultDisplay();
        }
        return d;
    }

    /**
     * Fixed rotation from Android's hardware sensor axes to the guest's portrait device frame.
     * Independent of the current UI display rotation so CoreMotion stays device-relative when
     * the activity rotates freely (portrait-natural phones: ROTATION_0; landscape-natural
     * tablets/foldables where natural landscape is guest LandscapeLeft: ROTATION_270).
     */
    private int readPortraitSensorRotation() {
        return portraitSensorRotation(currentDisplay(context));
    }

    static int portraitSensorRotation(Display display) {
        Display.Mode mode = display == null ? null : display.getMode();
        return mode == null ? Surface.ROTATION_0 :
                MotionAxes.portraitRotation(mode.getPhysicalWidth(), mode.getPhysicalHeight());
    }

    @Override
    public synchronized void onSensorChanged(SensorEvent e) {
        int kind = e.sensor == sensors[ACCELEROMETER] ? ACCELEROMETER :
                e.sensor == sensors[GYRO] ? GYRO : MAGNETOMETER;
        if (gates[kind] == null || !gates[kind].accept(e.timestamp, micros[kind])) return;
        float[] v = e.values;
        // Sensor events are stamped on elapsedRealtimeNanos' clock, the link's is the
        // monotonic one (System.nanoTime), which stops while the phone sleeps.
        long nanos = e.timestamp - (SystemClock.elapsedRealtimeNanos() - System.nanoTime());
        int rot = cachedPortraitRotation;
        float sx = MotionAxes.remapX(rot, v[0], v[1]);
        float sy = MotionAxes.remapY(rot, v[0], v[1]);
        if (kind == ACCELEROMETER) link.sensor(nanos, kind, -sx / G, -sy / G, -v[2] / G);
        else link.sensor(nanos, kind, sx, sy, v[2]);
    }

    @Override
    public void onAccuracyChanged(Sensor sensor, int accuracy) {
    }

    private final Sensor rotation, rate, userAcceleration;
    private DeviceMotion motion;

    // A new registration starts with empty caches, even on a reconnect at the same rate.
    private final class DeviceMotion implements SensorEventListener {
        private final int us, rateLatency, accelerationLatency;
        private final float[] lastRate = new float[3], lastAcceleration = new float[3];
        private final float[] quaternion = new float[4], motionSample = new float[10];
        private long rateTime, accelerationTime = -1;
        private MotionAxes.MotionPacer pacer;
        private final Runnable flushPending = () -> {
            synchronized (MotionSensors.this) {
                if (motion == this && pacer != null) pacer.onFlushTimeout(G);
            }
        };
        private final Runnable coalesceTimeout = () -> {
            synchronized (MotionSensors.this) {
                if (motion == this && pacer != null) pacer.onCoalesceTimeout(G);
            }
        };
        private final MotionAxes.MotionPacer.Callback pacerCallback = new MotionAxes.MotionPacer.Callback() {
            @Override public void emit(long ns, float[] q, float[] acceleration) { send(ns, q, acceleration); }
            @Override public void scheduleFlush(long delayMs) { handler.postDelayed(flushPending, delayMs); }
            @Override public void cancelFlush() { handler.removeCallbacks(flushPending); }
            @Override public void scheduleCoalesce(long delayMs) { handler.postDelayed(coalesceTimeout, delayMs); }
            @Override public void cancelCoalesce() { handler.removeCallbacks(coalesceTimeout); }
        };

        DeviceMotion(int us) {
            this.us = us;
            rateLatency = latency(rate);
            accelerationLatency = latency(userAcceleration);
        }

        private int latency(Sensor sensor) {
            return sensor == null ? 0 :
                    MotionAxes.batchLatencyUs(us, sensor.getMaxDelay(), sensor.getFifoMaxEventCount());
        }

        void start() {
            Sensor accel = sensors[ACCELEROMETER];
            if (!manager.registerListener(this, rotation, us, handler)) return;
            if (rate != null) manager.registerListener(this, rate, us, rateLatency, handler);
            MotionAxes.RawAcceleration raw = null;
            if (userAcceleration != null && accel != null && userAcceleration.getFifoMaxEventCount() == 0
                    && MotionAxes.useRaw(us, userAcceleration.getMaxDelay(), accel.getMaxDelay())
                    && manager.registerListener(this, accel, us, handler)) {
                raw = new MotionAxes.RawAcceleration();
            }
            pacer = new MotionAxes.MotionPacer(us, raw, pacerCallback);
            if (raw == null && userAcceleration != null) {
                manager.registerListener(this, userAcceleration, us, accelerationLatency, handler);
            }
        }

        void stop() {
            if (pacer != null) pacer.cancel();
            handler.removeCallbacks(flushPending);
            handler.removeCallbacks(coalesceTimeout);
        }

        private boolean fresh(long ns, long at, int latencyUs) {
            return Math.abs(ns - at) < (100_000L + latencyUs) * 1000;
        }

        @Override
        public void onSensorChanged(SensorEvent e) {
            // Keep cached rate and userAcceleration in natural sensor coordinates and
            // remap them with the same display rotation as the attitude when emitting,
            // so a live display rotation never mixes two coordinate frames in one sample.
            if (e.sensor == rate) {
                System.arraycopy(e.values, 0, lastRate, 0, 3);
                rateTime = e.timestamp;
                return;
            }
            if (e.sensor == userAcceleration) {
                // iOS's is in g, and the acceleration itself (Android's is the force).
                for (int i = 0; i < 3; ++i) lastAcceleration[i] = -e.values[i] / G;
                accelerationTime = e.timestamp;
                return;
            }
            synchronized (MotionSensors.this) {
                if (motion != this || pacer == null) return;
                if (e.sensor == sensors[ACCELEROMETER]) {
                    pacer.onRawAcceleration(e.timestamp, e.values, G);
                    return;
                }
                SensorManager.getQuaternionFromVector(quaternion, e.values);  // w, x, y, z
                pacer.onAttitude(e.timestamp, SystemClock.elapsedRealtimeNanos(), quaternion, G);
            }
        }

        private void send(long ns, float[] q, float[] acceleration) {
            int rot = cachedPortraitRotation;
            float[] m = motionSample;
            java.util.Arrays.fill(m, 0f);
            MotionAxes.remapQuaternion(rot, q, m);
            if (fresh(ns, rateTime, rateLatency)) {
                m[4] = MotionAxes.remapX(rot, lastRate[0], lastRate[1]);
                m[5] = MotionAxes.remapY(rot, lastRate[0], lastRate[1]);
                m[6] = lastRate[2];
            }
            if (acceleration == null && !pacer.usesRaw()
                    && fresh(ns, accelerationTime, accelerationLatency)) {
                acceleration = lastAcceleration;
            }
            if (acceleration != null) {
                m[7] = MotionAxes.remapX(rot, acceleration[0], acceleration[1]);
                m[8] = MotionAxes.remapY(rot, acceleration[0], acceleration[1]);
                m[9] = acceleration[2];
            }
            link.deviceMotion(ns - (SystemClock.elapsedRealtimeNanos() - System.nanoTime()), m);
        }

        @Override
        public void onAccuracyChanged(Sensor sensor, int accuracy) {
        }
    }

    // 9-axis north-referenced compass device motion (0xFF0C/0x04): requires a genuine
    // north-referenced rotation vector and live magnetometer samples; suppresses unavailable
    // or unreliable headings rather than falling back to arbitrary-reference game rotation.
    private final Sensor compassRotation, compassCalMag, compassMag;
    private final float[] compassRate = new float[3], compassAccel = new float[3];
    private final float[] compassMagRaw = new float[3], compassMagBias = new float[3];
    private final float[] compassQuat = new float[4], compassEnuQuat = new float[4], compassNwuQuat = new float[4];
    private final float[] compassSample = new float[18];
    private final float[] compassAccDegOut = new float[1];
    private long compassRateTime, compassAccelTime, compassMagTime;
    private boolean hasCompassMag, hasCompassCalMag, compassCalMagRegistered, loggedFirstCompass;
    private int compassCalMagAccuracy = SensorManager.SENSOR_STATUS_NO_CONTACT;
    private int compassRotationAccuracy = SensorManager.SENSOR_STATUS_NO_CONTACT;
    private final SensorEventListener compass = new SensorEventListener() {
        @Override
        public void onSensorChanged(SensorEvent e) {
            if (e.sensor == rate) {
                System.arraycopy(e.values, 0, compassRate, 0, 3);
                compassRateTime = e.timestamp;
                return;
            }
            if (e.sensor == userAcceleration) {
                for (int i = 0; i < 3; ++i) compassAccel[i] = -e.values[i] / G;
                compassAccelTime = e.timestamp;
                return;
            }
            if (e.sensor == compassCalMag && compassCalMag != compassMag) {
                compassCalMagAccuracy = e.accuracy;
                hasCompassCalMag = true;
                return;
            }
            if (e.sensor == compassMag) {
                System.arraycopy(e.values, 0, compassMagRaw, 0, 3);
                if (e.sensor.getType() == Sensor.TYPE_MAGNETIC_FIELD_UNCALIBRATED && e.values.length >= 6) {
                    System.arraycopy(e.values, 3, compassMagBias, 0, 3);
                } else {
                    compassMagBias[0] = compassMagBias[1] = compassMagBias[2] = 0f;
                    compassCalMagAccuracy = e.accuracy;
                    hasCompassCalMag = true;
                }
                compassMagTime = e.timestamp;
                hasCompassMag = true;
                return;
            }
            compassRotationAccuracy = e.accuracy;
            if (!hasCompassMag || Math.abs(e.timestamp - compassMagTime) >= 500_000_000L) return;
            boolean hasCalMag = compassCalMagRegistered;
            float estRad = e.values.length >= 5 ? e.values[4] : -1f;
            int calLevel = MotionAxes.compassCalibration(
                    compassCalMagAccuracy, hasCalMag, compassRotationAccuracy, estRad,
                    hasCompassCalMag, compassAccDegOut);
            if (calLevel == 0) return;
            float accDeg = compassAccDegOut[0];
            int rot = cachedPortraitRotation;
            SensorManager.getQuaternionFromVector(compassQuat, e.values);  // w, x, y, z
            MotionAxes.remapQuaternion(rot, compassQuat, compassEnuQuat);
            MotionAxes.enuToNwuQuaternion(compassEnuQuat, compassNwuQuat);

            float[] cm = compassSample;
            java.util.Arrays.fill(cm, 0f);
            System.arraycopy(compassNwuQuat, 0, cm, 0, 4);
            boolean hasGyro = rate != null && Math.abs(e.timestamp - compassRateTime) < 100_000_000L;
            if (hasGyro) {
                cm[4] = MotionAxes.remapX(rot, compassRate[0], compassRate[1]);
                cm[5] = MotionAxes.remapY(rot, compassRate[0], compassRate[1]);
                cm[6] = compassRate[2];
            }
            if (Math.abs(e.timestamp - compassAccelTime) < 100_000_000L) {
                cm[7] = MotionAxes.remapX(rot, compassAccel[0], compassAccel[1]);
                cm[8] = MotionAxes.remapY(rot, compassAccel[0], compassAccel[1]);
                cm[9] = compassAccel[2];
            }
            cm[10] = MotionAxes.remapX(rot, compassMagRaw[0], compassMagRaw[1]);
            cm[11] = MotionAxes.remapY(rot, compassMagRaw[0], compassMagRaw[1]);
            cm[12] = compassMagRaw[2];
            cm[13] = MotionAxes.remapX(rot, compassMagBias[0], compassMagBias[1]);
            cm[14] = MotionAxes.remapY(rot, compassMagBias[0], compassMagBias[1]);
            cm[15] = compassMagBias[2];
            cm[16] = MotionAxes.headingFromEnuQuaternion(compassEnuQuat);
            cm[17] = accDeg;
            if (!loggedFirstCompass) {
                loggedFirstCompass = true;
                Log.i("iDroid.MotionSensors", "compass motion active: heading=" + cm[16] + " acc=" + accDeg
                        + " cal=" + calLevel + " gyro=" + hasGyro);
            }
            long nanos = e.timestamp - (SystemClock.elapsedRealtimeNanos() - System.nanoTime());
            link.compassMotion(nanos, cm, calLevel | (hasGyro ? 0x100 : 0));
        }

        @Override
        public void onAccuracyChanged(Sensor sensor, int accuracy) {
            if (sensor == compassCalMag) {
                compassCalMagAccuracy = accuracy;
                hasCompassCalMag = true;
            } else if (sensor == compassRotation) {
                compassRotationAccuracy = accuracy;
            }
        }
    };

    void refreshOrientation() {
        handler.post(() -> {
            synchronized (MotionSensors.this) {
                if (gravity == null) {
                    if (micros[ORIENTATION] != 0) {
                        int cur = effectiveOrientation();
                        held = cur;
                        link.sensor(System.nanoTime(), ORIENTATION, cur, 0, 0);
                    }
                } else {
                    reportOrientation = true;
                }
            }
        });
    }

    // Which way up, sent on change or refresh. UIDeviceOrientation's numbers: 1 portrait,
    // 2 upside down, 3 landscape with the top to the left, 4 to the right, 5 face up, 6 face
    // down. Held up (gravity half or more in the screen's plane), follow the display.
    // Lying (0.9 g across the screen): face up or down. In between: what it was.
    private final Sensor gravity;
    private int displayOrientation = 1;  // UIDeviceOrientation synced to Android's display rotation (1..4)
    private int flatOrientation;         // 0=upright, 5=face up, 6=face down (from gravity Z)
    private int held;  // what was sent last; 0: none since it was turned on
    private boolean reportOrientation;
    private boolean pendingResync;  // resync requested before iOS enabled ORIENTATION
    private final Runnable pulseFollowup = this::completeOrientationPulse;

    private synchronized void completeOrientationPulse() {
        if (micros[ORIENTATION] == 0) return;
        // Always complete the synthetic portrait transition with the upright display
        // orientation (1..4), not face-up/face-down (5..6), so a landscape tablet lying flat
        // still delivers a real landscape transition to SpringBoard.
        int target = displayOrientation;
        held = target;
        link.sensor(System.nanoTime(), ORIENTATION, target, 0, 0);
    }

    private int effectiveOrientation() {
        return flatOrientation != 0 ? flatOrientation : displayOrientation;
    }

    /** Seeds the kernel's cached host orientation (for copyEvent) without emitting a HID event. */
    synchronized void seedHostOrientation() {
        link.sensor(0, ORIENTATION, effectiveOrientation(), 0, 1);
    }

    /** Syncs iOS's UIDeviceOrientation directly with Android's display quarter-turns (0..3). */
    synchronized void setDisplayQuarterTurns(int q) {
        int orient;
        switch (q & 3) {
            case 1:  orient = 3; break;  // LandscapeLeft (90 deg CCW)
            case 2:  orient = 2; break;  // PortraitUpsideDown (180 deg)
            case 3:  orient = 4; break;  // LandscapeRight (90 deg CW)
            default: orient = 1; break;  // Portrait
        }
        // A rotation reaches us again at layout. Replaying the old face-up/down
        // reading then can cancel the turn before iOS has laid out the app.
        if (orient == displayOrientation) return;
        displayOrientation = orient;
        if (micros[ORIENTATION] != 0 && held != orient) {
            held = orient;
            link.sensor(System.nanoTime(), ORIENTATION, orient, 0, 0);
        } else {
            link.sensor(0, ORIENTATION, orient, 0, 1);
        }
    }

    /**
     * Re-emits a non-portrait orientation once SpringBoard actually shows the Home Screen.
     * Early boot sends the initial orientation as soon as locationd sets ReportInterval,
     * before SpringBoard is listening; pulsing portrait -> current orientation lets
     * SpringBoard pick up landscape on first boot without requiring a physical rotation.
     */
    synchronized void resyncOrientation() {
        if (displayOrientation == 1) return;
        if (micros[ORIENTATION] == 0) {
            pendingResync = true;
            return;
        }
        pendingResync = false;
        pulseOrientation();
    }

    private void pulseOrientation() {
        // Mark the temporary portrait transition pulse synthetic (y=1) so the kernel keeps
        // the real host orientation in copyEvent() throughout the 200 ms interval.
        handler.removeCallbacks(pulseFollowup);
        link.sensor(0, ORIENTATION, displayOrientation, 0, 1);
        held = 1;
        link.sensor(System.nanoTime(), ORIENTATION, 1, 1, 0);
        handler.postDelayed(pulseFollowup, 200);
    }
    private final SensorEventListener orientation = new SensorEventListener() {
        @Override
        public void onSensorChanged(SensorEvent e) {
            // Preserve UIDeviceOrientationFaceUp (5) and FaceDown (6) from gravity Z while
            // returning to Android's display-derived orientation (1..4) whenever upright.
            synchronized (MotionSensors.this) {
                if (micros[ORIENTATION] == 0) return;
                int nextFlat = MotionAxes.flatFromGravity(e.values, G, flatOrientation);
                boolean unchanged = nextFlat == flatOrientation;
                boolean forced = reportOrientation;
                if (unchanged && !forced) return;
                reportOrientation = false;
                flatOrientation = nextFlat;
                // First touch refreshes the last turn unless gravity actually changed.
                int cur = unchanged && held == displayOrientation ? held : effectiveOrientation();
                if (micros[ORIENTATION] != 0 && (cur != held || forced)) {
                    held = cur;
                    long nanos = e.timestamp - (SystemClock.elapsedRealtimeNanos() - System.nanoTime());
                    link.sensor(nanos, ORIENTATION, cur, 0, 0);
                } else {
                    link.sensor(0, ORIENTATION, cur, 0, 1);
                }
            }
        }

        @Override
        public void onAccuracyChanged(Sensor sensor, int accuracy) {
        }
    };
}
