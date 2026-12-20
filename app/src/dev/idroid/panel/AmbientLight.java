// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.hardware.Sensor;
import android.hardware.SensorEvent;
import android.hardware.SensorEventListener;
import android.hardware.SensorManager;
import android.os.Handler;
import android.os.SystemClock;
import android.util.Log;

/**
 * This phone's ambient light as the iPhone's colour light sensor (kernel/hostlink.h kAmbientLight):
 * the light's CIE XYZ, Y in lux, on while iOS wants its samples. Android's light sensor gives the
 * lux; the colour temperature comes from the phone's own colour sensor where it has one Android
 * names (Xiaomi's front one), and is daylight's otherwise, which True Tone leaves as it is.
 */
final class AmbientLight implements SensorEventListener {
    private static final String TAG = "iDroidLight";
    private static final int FASTEST_US = 50_000;
    private static final float DAYLIGHT_K = 6504;
    // Colour sensors by their vendor's type names, the first the phone has. Xiaomi's stream
    // reports every 100 ms; its on-change twin can stay silent for minutes while the light moves.
    private static final String[] CCT_TYPES = {"xiaomi.sensor.front_cct_strm", "xiaomi.sensor.front_cct"};

    private final SensorManager manager;
    private final PanelLink link;
    private final Handler handler;
    private final Sensor lux, cct;
    private int micros;  // what it is on at; 0: off (guarded by this)
    private float lastLux = -1, lastKelvin = DAYLIGHT_K;  // on `handler`

    AmbientLight(SensorManager manager, PanelLink link, Handler handler) {
        this.manager = manager;
        this.link = link;
        this.handler = handler;
        lux = manager.getDefaultSensor(Sensor.TYPE_LIGHT);
        Sensor colour = null;
        for (String type : CCT_TYPES) {
            for (Sensor s : manager.getSensorList(Sensor.TYPE_ALL)) {
                if (type.equals(s.getStringType()) && !s.isWakeUpSensor()) {
                    colour = s;
                    break;
                }
            }
            if (colour != null) break;
        }
        cct = colour;
        Log.i(TAG, "light " + (lux != null ? lux.getName() : "none") + ", colour "
                + (cct != null ? cct.getName() + " (" + cct.getStringType() + ")" : "none"));
    }

    /** iOS wants a sample every `us` microseconds; 0: none. */
    synchronized void rate(int us) {
        if (lux == null || micros == us) return;
        if (micros != 0) manager.unregisterListener(this);
        micros = us;
        if (us == 0) return;
        int at = Math.max(us, FASTEST_US);
        manager.registerListener(this, lux, at, handler);
        if (cct != null) manager.registerListener(this, cct, at, handler);
    }

    synchronized void off() {
        manager.unregisterListener(this);
        micros = 0;
    }

    @Override
    public void onSensorChanged(SensorEvent e) {
        if (e.sensor == cct) {
            // Xiaomi's front sensor: the temperature in kelvin first (then its raw channels).
            if (e.values[0] >= 1000 && e.values[0] <= 25000) lastKelvin = e.values[0];
            if (lastLux < 0) return;
        } else {
            lastLux = Math.max(0, e.values[0]);
        }
        float[] xy = chromaticity(lastKelvin);
        float y = lastLux;
        long nanos = e.timestamp - (SystemClock.elapsedRealtimeNanos() - System.nanoTime());
        link.sensor(nanos, MotionSensors.AMBIENT_LIGHT, xy[0] / xy[1] * y, y, (1 - xy[0] - xy[1]) / xy[1] * y);
    }

    @Override
    public void onAccuracyChanged(Sensor sensor, int accuracy) {
    }

    /**
     * CIE 1931 xy of light at `kelvin`: a black body's below 4000 K (Kim et al.'s cubic fit),
     * daylight's above (CIE's daylight locus), where daylight and white LEDs lie. The black
     * body's line there is on the magenta side of them, and True Tone took green out of the
     * screen to make up for it.
     */
    static float[] chromaticity(float kelvin) {
        double t = Math.max(1667, Math.min(25000, kelvin));
        double t2 = t * t, t3 = t2 * t;
        double x, y;
        if (t < 4000) {
            x = -0.2661239e9 / t3 - 0.2343589e6 / t2 + 0.8776956e3 / t + 0.179910;
            double x2 = x * x, x3 = x2 * x;
            y = t <= 2222 ? -1.1063814 * x3 - 1.34811020 * x2 + 2.18555832 * x - 0.20219683
                    : -0.9549476 * x3 - 1.37418593 * x2 + 2.09137015 * x - 0.16748867;
        } else {
            x = t <= 7000 ? -4.6070e9 / t3 + 2.9678e6 / t2 + 0.09911e3 / t + 0.244063
                    : -2.0064e9 / t3 + 1.9018e6 / t2 + 0.24748e3 / t + 0.237040;
            y = -3.000 * x * x + 2.870 * x - 0.275;
        }
        return new float[] {(float) x, (float) y};
    }
}
