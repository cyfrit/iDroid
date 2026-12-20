// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.nio.ByteBuffer;

/** PanelLink holds its lock through selection and removal of a batch. */
final class PanelOutbox {
    private static final int SENSOR = 0x4E534449;  // 'IDSN'
    static final int ORIENTATION = 5, AMBIENT_LIGHT = 6, COMPASS_MOTION = 7;

    enum Text {
        NONE, CHORD, KEY;

        int delayFrom(Text previous) {
            if (this == NONE && previous == NONE) return 0;
            // Bound traffic into the Mac's 64 KiB HID queue. WebKit handles
            // normal keys (including Tab and Return) and text input through
            // different paths. Allow for a selection change in either direction.
            return this == CHORD && previous == CHORD ? 28 : 120;
        }
    }

    final PanelOutput input = new PanelOutput();
    private final PanelOutput motion = new PanelOutput();
    private int samples;

    boolean full() { return samples >= 9; }
    boolean isEmpty() { return input.size() == 0 && samples == 0; }

    void reading(long nanos, int id, float x, float y, float z) {
        // On-change sensors may never repeat a sample dropped during a motion burst.
        boolean onChange = id == ORIENTATION || id == AMBIENT_LIGHT;
        if (!onChange && full()) return;
        (onChange ? input.sample(nanos, SENSOR) : sensor(nanos, SENSOR))
                .putInt(id).putFloat(x).putFloat(y).putFloat(z);
    }

    ByteBuffer sensor(long nanos, int magic) {
        // Input can overtake this batch, so its first sample needs its own TIME.
        if (samples++ == 0) motion.requireTime();
        return motion.sample(nanos, magic);
    }

    PanelOutput next() {
        if (input.size() != 0) return input;
        // Nine samples including their TIME records fit in one 1024-byte batch
        // (largest is IDCM: 80-byte wire record + 20-byte IDTM header = 100 bytes,
        // expanding to the 108-byte kernel CompassMotionReport v2; minimum batch >= 108 bytes + header).
        samples = 0;
        input.requireTime();
        return motion;
    }

    void reset() {
        input.clear();
        motion.clear();
        samples = 0;
    }
}
