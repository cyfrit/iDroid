// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.os.Build;
import android.util.Log;
import android.view.SurfaceControl;
import android.view.SurfaceView;

import org.lsposed.hiddenapibypass.HiddenApiBypass;

/**
 * The display's colour matrix from iOS (Night Shift, True Tone: kernel/hostlink.h color_matrix),
 * set as SurfaceFlinger's colour transform on the layer of the view that shows the panel. That
 * layer holds both the canvas the panel draws and the GPU's layer (app/jni/display.c), so both
 * paths take it; SurfaceFlinger applies it on linear RGB, as the panel's own hardware would.
 * Only this app's layer changes; the transform goes when the layer does.
 */
final class ColorTransform {
    private static final String TAG = "iDroidColor";
    private static final float[] NO_TRANSLATION = {0, 0, 0};
    private static final float[] IDENTITY = {1, 0, 0, 0, 1, 0, 0, 0, 1};

    private float[] matrix;  // row-major, out = m · in; null until this guest gives one
    private SurfaceView target;
    private boolean failed;

    synchronized void set(float[] m) {
        matrix = m;
        apply();
    }

    /** The view that shows the panel now (the phone's, or an external display's). */
    synchronized void target(SurfaceView view) {
        target = view;
        apply();
    }

    private void apply() {
        if (Build.VERSION.SDK_INT < 29 || failed || target == null) return;
        SurfaceControl sc = target.getSurfaceControl();
        if (sc == null || !sc.isValid()) return;
        // The panel's own calibration (about 0.998 on the diagonal, Night Shift off) is no change.
        float[] m = matrix != null ? matrix : IDENTITY;
        boolean neutral = true;
        for (int i = 0; i < 9; i++) neutral &= Math.abs(m[i] - IDENTITY[i]) < 0.01f;
        if (neutral) m = IDENTITY;
        // SurfaceFlinger reads the nine floats column by column.
        float[] columns = {m[0], m[3], m[6], m[1], m[4], m[7], m[2], m[5], m[8]};
        try {
            SurfaceControl.Transaction t = new SurfaceControl.Transaction();
            HiddenApiBypass.invoke(SurfaceControl.Transaction.class, t, "setColorTransform", sc, columns,
                    NO_TRANSLATION);
            // A hardware composer may take a layer's colour transform and not apply it (Qualcomm's
            // on SM8850: the screen stayed neutral while screenshots, composed by SurfaceFlinger,
            // were tinted). A rounded corner, which the GPU's layer inherits and no composer
            // draws, has SurfaceFlinger compose the panel itself while the colour is changed.
            HiddenApiBypass.invoke(SurfaceControl.Transaction.class, t, "setCornerRadius", sc,
                    neutral ? 0f : 1f);
            t.apply();
        } catch (Throwable e) {
            failed = true;
            Log.w(TAG, "the layer's colour transform cannot be set", e);
        }
    }
}
