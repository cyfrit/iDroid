// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

/** Host JVM checks for motion sampling and display-frame conversion. */
public final class MotionAxesTest {
    private static final float G = 9.80665f;
    private static final float S2 = (float) Math.sqrt(0.5);
    private static int failures;

    private static void check(boolean cond, String msg) {
        if (!cond) {
            System.err.println("FAIL: " + msg);
            failures++;
        } else {
            System.out.println("ok " + msg);
        }
    }

    private static boolean near(float a, float b) {
        return Math.abs(a - b) < 1e-5f;
    }

    private static void testVectorRemap() {
        check(near(MotionAxes.remapX(MotionAxes.ROTATION_0, 2, 3), 2) &&
              near(MotionAxes.remapY(MotionAxes.ROTATION_0, 2, 3), 3),
              "ROTATION_0 is identity");
        check(near(MotionAxes.remapX(MotionAxes.ROTATION_90, 2, 3), -3) &&
              near(MotionAxes.remapY(MotionAxes.ROTATION_90, 2, 3), 2),
              "ROTATION_90 maps natural (+x, +y) to screen (+y, -x)");
        check(near(MotionAxes.remapX(MotionAxes.ROTATION_180, 2, 3), -2) &&
              near(MotionAxes.remapY(MotionAxes.ROTATION_180, 2, 3), -3),
              "ROTATION_180 negates both screen axes");
        check(near(MotionAxes.remapX(MotionAxes.ROTATION_270, 2, 3), 3) &&
              near(MotionAxes.remapY(MotionAxes.ROTATION_270, 2, 3), -2),
              "ROTATION_270 maps natural (+x, +y) to screen (-y, +x)");
    }

    private static void testFlatFromGravity() {
        check(MotionAxes.flatFromGravity(new float[]{0, 0, G}, G, 0) == 5 &&
              MotionAxes.flatFromGravity(new float[]{0, 0, -G}, G, 5) == 6,
              "face up and face down follow the sign of Z");
        for (int sign : new int[]{-1, 1}) {
            check(MotionAxes.flatFromGravity(new float[]{sign * G, 0, 0}, G, 5) == 0 &&
                  MotionAxes.flatFromGravity(new float[]{0, sign * G, 0}, G, 6) == 0,
                  "upright in either display frame leaves the turn to Android");
        }
        for (int held : new int[]{0, 5, 6}) {
            check(MotionAxes.flatFromGravity(new float[]{0.47f * G, 0, 0.88f * G}, G, held) == held &&
                  MotionAxes.flatFromGravity(new float[]{0, 0, 0.7f * G}, G, held) == held &&
                  MotionAxes.flatFromGravity(new float[]{1.3f * G, 0, 0}, G, held) == held &&
                  MotionAxes.flatFromGravity(new float[]{Float.NaN, 0, G}, G, held) == held,
                  "hysteresis and motion preserve state " + held);
        }
    }

    private static long[] runGate(int us, long... millis) {
        MotionAxes.RateGate gate = new MotionAxes.RateGate();
        long count = 0, maxGap = 0, last = -1;
        for (long ms : millis) {
            long ns = ms * 1_000_000L;
            if (gate.accept(ns, us)) {
                if (last >= 0) maxGap = Math.max(maxGap, ns - last);
                last = ns;
                count++;
            }
        }
        return new long[]{count, maxGap};
    }

    private static long[] alternatingMillis(int count, long a, long b) {
        long[] out = new long[count];
        for (int i = 1; i < count; i++) out[i] = out[i - 1] + ((i & 1) == 1 ? a : b);
        return out;
    }

    private static void testIdleSampling() {
        check(MotionAxes.useRaw(200_000, 20_000, 200_000) &&
              !MotionAxes.useRaw(500_000, 20_000, 500_000) &&
              !MotionAxes.useRaw(200_000, 0, 200_000) &&
              !MotionAxes.useRaw(200_000, 200_000, 200_000) &&
              !MotionAxes.useRaw(200_000, 20_000, 40_000),
              "only substitute when the accelerometer can meet the slow request");
        check(MotionAxes.batchLatencyUs(200_000, 20_000, 16) == 100_000 &&
              MotionAxes.batchLatencyUs(200_000, 20_000, 0) == 0 &&
              MotionAxes.batchLatencyUs(200_000, 200_000, 16) == 0 &&
              MotionAxes.batchLatencyUs(200_000, 0, 16) == 0,
              "only batch an oversampling auxiliary sensor with a FIFO");
        for (int us : new int[]{10_000, 20_000, 50_000, 100_000, 199_999}) {
            MotionAxes.RateGate gate = new MotionAxes.RateGate();
            check(!MotionAxes.useRaw(us, 5_000, 200_000) &&
                  MotionAxes.batchLatencyUs(us, 5_000, 16) == 0 &&
                  gate.accept(0, us) && gate.accept(5_000_000, us),
                  "native, immediate samples at " + us + " us");
        }
        MotionAxes.RateGate gate = new MotionAxes.RateGate();
        int count = 0;
        for (int i = 0; i < 50; i++) {
            if (gate.accept(i * 20_000_000L, 200_000)) count++;
        }
        check(count == 5, "50 Hz input delivers five samples per second at idle");
        check(gate.accept(10, 200_000) && gate.accept(190_000_010, 200_000),
              "clock reset and on-rate jitter do not cost a sample");
        check(!gate.accept(191_000_000, 200_000) && !gate.accept(192_000_000, 0) &&
              new MotionAxes.RateGate().accept(193_000_000, 200_000),
              "a fresh registration does not inherit the previous deadline");
        gate = new MotionAxes.RateGate();
        check(gate.accept(0, 200_000) && gate.accept(130_000_000, 200_000),
              "do not turn a 130 ms cadence into a stale 260 ms gap");
        gate = new MotionAxes.RateGate();
        check(gate.accept(0, 500_000) && !gate.accept(250_000_000, 500_000) &&
              gate.accept(500_000_000, 500_000), "honor intervals longer than the FastPath window");

        long[] jitter120 = runGate(200_000, 0, 120, 260);
        check(jitter120[0] == 3 && jitter120[1] == 140_000_000L,
              "0, 120, 260 ms jitter keeps FastPath gaps under 250 ms");
        long[] repeat120 = runGate(200_000, alternatingMillis(9, 120, 140));
        long[] repeat110 = runGate(200_000, alternatingMillis(9, 110, 140));
        long[] longShort = runGate(200_000, 0, 145, 240, 395, 490, 645);
        long[] threeStep = runGate(200_000, 0, 75, 150, 250, 325, 400, 500);
        check(repeat120[1] < 250_000_000L && repeat110[1] < 250_000_000L &&
              longShort[1] < 250_000_000L && threeStep[1] < 250_000_000L,
              "sustained and alternating jitter never exceed the 250 ms FastPath window");

        long[] steady10Hz = runGate(200_000, 0, 100, 200, 300, 400, 500, 600, 700, 800, 900);
        long[] steady15Hz = runGate(200_000, 0, 67, 133, 200, 267, 333, 400, 467, 533, 600,
                                    667, 733, 800, 867, 933);
        long[] jitter50Hz = runGate(200_000, alternatingMillis(50, 15, 25));
        long[] jitter20Hz = runGate(200_000, alternatingMillis(20, 40, 60));
        long[] burstAfterSlow = runGate(200_000, 0, 210, 211, 420);
        check(steady10Hz[0] == 5 && steady10Hz[1] == 200_000_000L &&
              steady15Hz[0] == 5 && steady15Hz[1] == 200_000_000L &&
              jitter50Hz[0] == 5 && jitter50Hz[1] < 250_000_000L &&
              jitter20Hz[0] == 5 && jitter20Hz[1] < 250_000_000L &&
              burstAfterSlow[0] == 3 && burstAfterSlow[1] == 210_000_000L,
              "in-budget cadences stay at idle rate without extra wakeups");
    }

    private static void testUserAcceleration() {
        float[] out = new float[3], flat = {1, 0, 0, 0}, pitch = {S2, S2, 0, 0};
        check(MotionAxes.userAcceleration(flat, flat, 1, new float[]{0, 0, 2 * G}, G, out) &&
              near(out[0], 0) && near(out[1], 0) && near(out[2], -1),
              "upward acceleration has the iOS sign and units");
        check(MotionAxes.userAcceleration(pitch, pitch, 1, new float[]{G / 2, G, 0}, G, out) &&
              near(out[0], -0.5f) && near(out[1], 0) && near(out[2], 0) &&
              near(MotionAxes.remapY(MotionAxes.ROTATION_270, out[0], out[1]), 0.5f),
              "subtract portrait gravity before remapping lateral acceleration");
        float[] roll = {2, 0, 2, 0};
        check(MotionAxes.userAcceleration(roll, roll, 1, new float[]{-G, 0, 0}, G, out) &&
              near(out[0], 0) && near(out[1], 0) && near(out[2], 0),
              "non-unit quaternion still removes one g");
        MotionAxes.RawAcceleration raw = new MotionAxes.RawAcceleration();
        float[] tilted = {0, G * S2, G * S2};
        check(raw.sample(0, flat, G) == null, "no acceleration before the first reading");
        raw.record(100_000_000, tilted);
        out = raw.sample(200_000_000, new float[]{-S2, -S2, 0, 0}, G);
        check(out != null && near(out[0], 0) && near(out[1], 0) && near(out[2], 0),
              "halfway through a pitch, a quaternion sign flip does not leak gravity");
        check(raw.sample(400_000_000, pitch, G) == null,
              "do not reuse a stale reading across intervals");
        raw.record(600_000_000, tilted);
        check(raw.sample(700_000_000, pitch, G) == null,
              "do not interpolate across an interrupted attitude span");
        raw.record(910_000_000, tilted);
        check(raw.sample(900_000_000, pitch, G) == null,
              "do not extrapolate future readings");
        raw.record(900_000_000, tilted);
        check(raw.sample(900_000_000, new float[4], G) == null,
              "invalid attitude cannot replay the previous acceleration");
        raw = new MotionAxes.RawAcceleration();
        raw.record(90, tilted);
        boolean firstNull = raw.sample(100, flat, G) == null;
        raw.record(101, new float[]{0, 0, G});
        check(firstNull && raw.sample(101, flat, G) != null,
              "a reconnect needs matching timestamps or two fresh attitudes");

        // Interleaved callbacks: raw accel repeatedly arrives ahead of attitude timestamps.
        raw = new MotionAxes.RawAcceleration();
        raw.record(100_000_000, new float[]{G / 2, G * S2, G * S2});
        boolean leadingNull = raw.sample(0, flat, G) == null;
        raw.record(300_000_000, new float[]{-G / 4, G, 0});
        float[] s1 = raw.sample(200_000_000, new float[]{-S2, -S2, 0, 0}, G);
        boolean ok1 = s1 != null && near(s1[0], -0.5f) && near(s1[1], 0) && near(s1[2], 0);
        raw.record(500_000_000, new float[]{G / 4, G * S2, G * S2});
        float[] s2 = raw.sample(400_000_000, pitch, G);
        boolean ok2 = s2 != null && near(s2[0], 0.25f) && near(s2[1], 0) && near(s2[2], 0);
        raw.record(700_000_000, new float[]{0, 0, G});
        float[] s3 = raw.sample(600_000_000, flat, G);
        boolean ok3 = s3 != null && near(s3[0], -0.25f) && near(s3[1], 0) && near(s3[2], 0);
        check(leadingNull && ok1 && ok2 && ok3,
              "interleaved accel ahead of attitude interpolates the prior raw reading");

        // Ring history also covers exact matches and duplicate future timestamps, while newer usable wins.
        raw = new MotionAxes.RawAcceleration();
        raw.record(0, new float[]{G / 2, 0, G});
        raw.record(200_000_000, new float[]{0, 0, G});
        raw.record(200_000_000, new float[]{0, 0, G});
        out = raw.sample(0, flat, G);
        boolean exactPrior = out != null && near(out[0], -0.5f) && near(out[1], 0) && near(out[2], 0);
        raw = new MotionAxes.RawAcceleration();
        raw.sample(0, flat, G);
        raw.record(50_000_000, new float[]{G, 0, G});
        raw.record(150_000_000, new float[]{G / 4, 0, G});
        out = raw.sample(200_000_000, flat, G);
        boolean prefersNewer = out != null && near(out[0], -0.25f) && near(out[1], 0) && near(out[2], 0);
        check(exactPrior && prefersNewer,
              "ring history keeps exact prior matches and picks the newer usable sample");

        // Multi-callback accel lead: 190, 210, 230 ms arrive before attitude at 200 ms.
        raw = new MotionAxes.RawAcceleration();
        float[] accel190 = {G / 2, G, 0};
        float[] expected = new float[3];
        MotionAxes.userAcceleration(flat, pitch, 190f / 200f, accel190, G, expected);
        boolean startNull = raw.sample(0, flat, G) == null;
        raw.record(190_000_000, accel190);
        raw.record(210_000_000, new float[]{0, G, 0});
        raw.record(230_000_000, new float[]{-G, G, 0});
        out = raw.sample(200_000_000, pitch, G);
        check(startNull && out != null && near(out[0], -0.5f) &&
              near(out[0], expected[0]) && near(out[1], expected[1]) && near(out[2], expected[2]),
              "multi-callback accel lead picks 190 ms reading for 200 ms attitude");

        // Repeated cycles of 50 Hz accel with delayed 5 Hz attitude delivery and duplicate timestamps.
        raw = new MotionAxes.RawAcceleration();
        boolean cyclesOk = raw.sample(0, flat, G) == null;
        float[] prevQ = flat;
        long nextAccelMs = 10;
        for (int cycle = 1; cycle <= 4; cycle++) {
            long attitudeMs = cycle * 200L;
            long targetMs = attitudeMs - 10;
            while (nextAccelMs <= attitudeMs + 50) {
                raw.record(nextAccelMs * 1_000_000L, new float[]{(nextAccelMs / 1000f) * G, 0, G});
                nextAccelMs += 20;
            }
            // Duplicate newest timestamp and negative timestamp must not evict usable readings.
            raw.record((nextAccelMs - 20) * 1_000_000L, new float[]{0, 0, G});
            raw.record(-1, new float[]{9 * G, 0, G});
            float[] curQ = (cycle & 1) == 1 ? pitch : flat;
            MotionAxes.userAcceleration(prevQ, curQ, 190f / 200f,
                    new float[]{(targetMs / 1000f) * G, 0, G}, G, expected);
            out = raw.sample(attitudeMs * 1_000_000L, curQ, G);
            cyclesOk &= out != null && near(out[0], -targetMs / 1000f) &&
                    near(out[0], expected[0]) && near(out[1], expected[1]) && near(out[2], expected[2]);
            prevQ = curQ;
        }
        check(cyclesOk, "oversampled accel with delayed attitude delivery stays interpolated across cycles");

        // Consumed exact/trailing readings never replay, and backward attitudes do not clear tracking.
        raw = new MotionAxes.RawAcceleration();
        raw.record(0, new float[]{G / 2, 0, G});
        float[] exact0 = raw.sample(0, flat, G);
        boolean noReplay0 = exact0 != null && near(exact0[0], -0.5f) &&
                raw.sample(200_000_000, flat, G) == null;
        raw.record(200_000_000, new float[]{-G / 4, 0, G});
        boolean exact200 = raw.sample(200_000_000, flat, G) != null;
        boolean backwardDropped = raw.sample(190_000_000, flat, G, MotionAxes.COALESCE_NS) == null &&
                raw.sample(400_000_000, flat, G) == null;
        raw.record(401_000_000, new float[]{G / 4, 0, G});
        float[] trail400 = raw.sample(400_000_000, flat, G, MotionAxes.COALESCE_NS);
        boolean noReplayTrail = trail400 != null && near(trail400[0], -0.25f) &&
                raw.sample(600_000_000, flat, G, MotionAxes.COALESCE_NS) == null;
        check(noReplay0 && exact200 && backwardDropped && noReplayTrail,
              "consumed readings never replay and backward attitudes preserve consumed state");
    }

    private static final class PacerRig implements MotionAxes.MotionPacer.Callback {
        final java.util.List<long[]> times = new java.util.ArrayList<long[]>();
        final java.util.List<float[]> qs = new java.util.ArrayList<float[]>(),
                accels = new java.util.ArrayList<float[]>();
        final MotionAxes.MotionPacer pacer;
        long nowNs, lastEmittedNs = -1, maxAgeNs, flushAtNs = -1, coalesceAtNs = -1;
        int flushScheduled, flushFired, flushCancelled, coalesceScheduled, coalesceFired, coalesceCancelled;

        PacerRig(int us, boolean withRaw) {
            pacer = new MotionAxes.MotionPacer(us, withRaw ? new MotionAxes.RawAcceleration() : null, this);
        }

        @Override public void emit(long ns, float[] q, float[] accel) {
            if (lastEmittedNs >= 0) maxAgeNs = Math.max(maxAgeNs, nowNs - lastEmittedNs);
            times.add(new long[]{nowNs, ns});
            qs.add(q.clone());
            accels.add(accel == null ? null : accel.clone());
            lastEmittedNs = ns;
        }

        @Override public void scheduleFlush(long delayMs) { flushScheduled++; flushAtNs = nowNs + delayMs * 1_000_000L; }
        @Override public void cancelFlush() { flushCancelled++; flushAtNs = -1; }
        @Override public void scheduleCoalesce(long delayMs) { coalesceScheduled++; coalesceAtNs = nowNs + delayMs * 1_000_000L; }
        @Override public void cancelCoalesce() { coalesceCancelled++; coalesceAtNs = -1; }

        void advanceTo(long targetNs) {
            while (true) {
                long next = Long.MAX_VALUE;
                boolean runCoalesce = false;
                if (flushAtNs >= 0 && flushAtNs <= targetNs && flushAtNs < next) next = flushAtNs;
                if (coalesceAtNs >= 0 && coalesceAtNs <= targetNs && coalesceAtNs <= next) {
                    next = coalesceAtNs;
                    runCoalesce = true;
                }
                if (next == Long.MAX_VALUE) break;
                nowNs = next;
                if (lastEmittedNs >= 0) maxAgeNs = Math.max(maxAgeNs, nowNs - lastEmittedNs);
                if (runCoalesce) { coalesceAtNs = -1; coalesceFired++; pacer.onCoalesceTimeout(G); }
                else { flushAtNs = -1; flushFired++; pacer.onFlushTimeout(G); }
            }
            nowNs = targetNs;
            if (lastEmittedNs >= 0) maxAgeNs = Math.max(maxAgeNs, nowNs - lastEmittedNs);
        }

        void attitude(long sampleMs, long deliverMs, float[] q) {
            advanceTo(deliverMs * 1_000_000L);
            float[] scratch = q.clone();
            pacer.onAttitude(sampleMs * 1_000_000L, nowNs, scratch, G);
            java.util.Arrays.fill(scratch, 99f);
        }

        void accel(long sampleMs, long deliverMs, float[] values) {
            advanceTo(deliverMs * 1_000_000L);
            float[] scratch = values.clone();
            pacer.onRawAcceleration(sampleMs * 1_000_000L, scratch, G);
            java.util.Arrays.fill(scratch, 99f);
        }

        boolean emittedMs(long... expectedMs) {
            if (times.size() != expectedMs.length) return false;
            for (int i = 0; i < expectedMs.length; i++) {
                if (times.get(i)[1] != expectedMs[i] * 1_000_000L) return false;
            }
            return true;
        }
    }

    private static void testIdleFlush() {
        float[] flat = {1, 0, 0, 0}, pitch = {S2, S2, 0, 0};

        PacerRig steady5 = new PacerRig(200_000, false);
        for (int i = 0; i < 5; i++) steady5.attitude(i * 200L, i * 200L, flat);
        PacerRig steady50 = new PacerRig(200_000, false);
        for (int i = 0; i < 50; i++) steady50.attitude(i * 20L, i * 20L + 5, flat);
        PacerRig slow500 = new PacerRig(500_000, false);
        for (long ms : new long[]{0, 250, 500}) slow500.attitude(ms, ms, flat);
        check(steady5.emittedMs(0, 200, 400, 600, 800) && steady5.flushScheduled == 0 &&
              steady50.emittedMs(0, 200, 400, 600, 800) && steady50.flushFired == 0 &&
              steady50.maxAgeNs < 250_000_000L &&
              slow500.emittedMs(0, 500) && slow500.flushScheduled == 0,
              "steady 5 Hz, steady 50 Hz, and >= 250 ms intervals fire zero extra flushes");

        // Parameterized 50 Hz -> 5 Hz transitions across stop offsets (20 ms cancels; 60/140/180 flush).
        boolean stopsOk = true;
        for (int stopMs : new int[]{20, 60, 140, 180}) {
            PacerRig rig = new PacerRig(200_000, false);
            for (int ms = 0; ms <= stopMs; ms += 20) rig.attitude(ms, ms + 5, ms == stopMs ? pitch : flat);
            rig.attitude(stopMs + 200, stopMs + 205, flat);
            rig.attitude(stopMs + 400, stopMs + 405, flat);
            boolean flushes = stopMs >= 60;
            stopsOk &= rig.maxAgeNs < 250_000_000L && rig.flushFired == (flushes ? 1 : 0) &&
                    (flushes
                            ? rig.emittedMs(0, stopMs, stopMs + 200, stopMs + 400) &&
                              near(rig.qs.get(1)[0], pitch[0]) && near(rig.qs.get(1)[1], pitch[1])
                            : rig.emittedMs(0, stopMs + 200, stopMs + 400));
        }
        check(stopsOk, "50 Hz -> 5 Hz stops at 20/60/140/180 ms keep FastPath under 250 ms");
    }

    private static void testTrailingRawCoalesce() {
        float[] flat = {1, 0, 0, 0}, pitch = {S2, S2, 0, 0}, expected = new float[3];

        // Parameterized raw-accel phase offsets: leading (-10 ms), +50 ms 5 Hz phase (-150 ms),
        // trailing before (-1 ms), and trailing after (+1 ms).
        int[][] phases = {
                {-10, 0, 0, 0},     // accel leads by 10 ms: zero coalesce timers
                {-150, 0, 1, 1},    // 50/250/450 ms vs 0/200/400 ms: startup timeout only, zero after
                {-1, 3, 3, 0},      // 199/399/599 ms trailing 2 ms late: coalesced, zero timeouts
                {1, 2, 4, 0},       // 201/401/601 ms trailing 2 ms late: coalesced, zero timeouts
        };
        boolean phasesOk = true;
        for (int[] p : phases) {
            int offsetMs = p[0], lagMs = p[1], wantSched = p[2], wantFired = p[3];
            PacerRig rig = new PacerRig(200_000, true);
            if (offsetMs == -10 || offsetMs == -1) rig.accel(0, 0, new float[]{0, 0, G});
            rig.attitude(0, 0, flat);
            if (offsetMs == 1) rig.accel(1, 3, new float[]{G / 4, 0, G});
            float[] prevQ = flat;
            for (int i = 1; i <= 3; i++) {
                long attMs = i * 200L, rawMs = attMs + offsetMs;
                float[] curQ = (i & 1) == 1 ? pitch : flat;
                float[] rawVals = {i * 0.25f * G, G, 0};
                if (rawMs + lagMs < attMs) {
                    rig.accel(rawMs, rawMs + lagMs, rawVals);
                    rig.attitude(attMs, attMs, curQ);
                } else {
                    rig.attitude(attMs, attMs, curQ);
                    rig.accel(rawMs, rawMs + lagMs, rawVals);
                }
                if (offsetMs > 0) MotionAxes.userAcceleration(curQ, curQ, 1, rawVals, G, expected);
                else MotionAxes.userAcceleration(prevQ, curQ, (200f + offsetMs) / 200f, rawVals, G, expected);
                float[] got = rig.accels.get(i);
                phasesOk &= rig.times.get(i)[1] == attMs * 1_000_000L && got != null &&
                        near(got[0], expected[0]) && near(got[1], expected[1]) &&
                        near(got[2], expected[2]) && !near(got[0], 0f);
                prevQ = curQ;
            }
            phasesOk &= rig.coalesceScheduled == wantSched && rig.coalesceFired == wantFired &&
                    rig.maxAgeNs < 250_000_000L;
            if (offsetMs == 1) {
                rig.attitude(800, 800, flat);
                rig.advanceTo(830_000_000L);
                phasesOk &= rig.accels.get(4) == null;
            }
        }
        check(phasesOk, "raw accel works across leading, +50 ms phase, -1 ms trailing, and +1 ms trailing");

        // Backward/duplicate attitudes drop cleanly without replaying consumed accel or regressing FastPath.
        PacerRig backward = new PacerRig(200_000, true);
        backward.accel(0, 0, new float[]{0, 0, G});
        backward.attitude(0, 0, flat);
        backward.accel(200, 200, new float[]{G / 2, 0, G});
        backward.attitude(200, 200, pitch);
        backward.attitude(190, 205, flat);  // backward
        backward.attitude(200, 210, flat);  // duplicate
        backward.attitude(400, 400, flat);
        backward.advanceTo(430_000_000L);
        PacerRig backSup = new PacerRig(200_000, false);
        backSup.attitude(0, 0, flat);
        backSup.attitude(20, 20, flat);
        backSup.attitude(60, 60, pitch);    // suppressed
        backSup.attitude(40, 65, flat);     // backward relative to suppressed 60
        backSup.advanceTo(240_000_000L);
        check(backward.emittedMs(0, 200, 400) && backward.accels.get(2) == null &&
              backward.lastEmittedNs == 400_000_000L &&
              backSup.emittedMs(0, 60) && near(backSup.qs.get(1)[0], pitch[0]),
              "backward and duplicate attitudes never replay raw accel or regress timestamps");

        // Stalled accel clamps coalesce to FastPath budget; newer accepted attitude flushes prior deferred.
        PacerRig stalled = new PacerRig(200_000, true);
        stalled.accel(0, 0, new float[]{0, 0, G});
        stalled.attitude(0, 0, flat);
        stalled.attitude(200, 215, flat);  // clamped to 15 ms (fires at 230 ms)
        stalled.advanceTo(235_000_000L);
        int schedBeforeLate = stalled.coalesceScheduled;
        stalled.attitude(400, 435, flat);  // past 200 + 230 ms: sends immediately
        PacerRig burst = new PacerRig(200_000, true);
        burst.accel(0, 0, new float[]{0, 0, G});
        burst.attitude(0, 0, flat);
        burst.attitude(200, 200, pitch);
        burst.attitude(400, 205, flat);
        burst.advanceTo(230_000_000L);
        check(stalled.emittedMs(0, 200, 400) && stalled.times.get(1)[0] == 230_000_000L &&
              stalled.accels.get(1) == null && stalled.times.get(2)[0] == 435_000_000L &&
              stalled.coalesceScheduled == schedBeforeLate &&
              burst.emittedMs(0, 200, 400) && burst.coalesceCancelled == 1 &&
              near(burst.qs.get(1)[0], pitch[0]),
              "stalled accel respects FastPath budget and newer accepted attitude preserves order");

        // Combined 50 Hz drop flush + trailing accel coalesce, plus cancel/stop hygiene.
        PacerRig combined = new PacerRig(200_000, true);
        for (int ms = 0; ms <= 180; ms += 20) {
            combined.accel(ms, ms, new float[]{0.5f * G, 0, G});
            combined.attitude(ms, ms, flat);
        }
        combined.attitude(380, 380, flat);
        combined.accel(379, 382, new float[]{-0.5f * G, 0, G});
        PacerRig stopped = new PacerRig(200_000, true);
        stopped.attitude(0, 0, flat);
        stopped.attitude(20, 10, pitch);
        boolean armed = stopped.flushAtNs >= 0 && stopped.coalesceAtNs >= 0;
        stopped.pacer.cancel();
        stopped.pacer.onCoalesceTimeout(G);
        stopped.pacer.onFlushTimeout(G);
        check(combined.emittedMs(0, 180, 380) && combined.flushFired == 1 &&
              combined.coalesceFired == 0 && combined.maxAgeNs < 250_000_000L &&
              combined.accels.get(1) != null && near(combined.accels.get(1)[0], -0.5f) &&
              combined.accels.get(2) != null && near(combined.accels.get(2)[0], 0.5f) &&
              armed && stopped.flushAtNs < 0 && stopped.coalesceAtNs < 0 &&
              stopped.flushCancelled == 1 && stopped.coalesceCancelled == 1 && stopped.times.isEmpty(),
              "50 Hz drop flush, trailing coalesce, and cancel hygiene compose cleanly");
    }

    private static void testFoldingDisplay() {
        // Same natural sample before, during and after switching to a landscape panel.
        float[] q = {S2, 0, 0, -S2}, out = new float[4];
        for (int width : new int[]{1080, 2400, 1080}) {
            int rot = MotionAxes.portraitRotation(width, 1800);
            MotionAxes.remapQuaternion(rot, q, out);
            float x = MotionAxes.remapX(rot, -G, 0), y = MotionAxes.remapY(rot, -G, 0);
            boolean inner = width == 2400;
            check(near(x, inner ? 0 : -G) && near(y, inner ? G : 0) &&
                  near(out[2], inner ? 0 : -S2) && near(out[3], inner ? 1 : S2),
                  "portrait vectors and attitude for physical width " + width);
        }
    }

    private static void testQuaternionRemap() {
        float[] out = new float[10];
        // Device rotated +90° CCW in world space -> q_dev = (cos 45°, 0, 0, +sin 45°).
        // At ROTATION_90 the screen aligns with world, so screen attitude must be identity (0, 0, 0, 1).
        MotionAxes.remapQuaternion(MotionAxes.ROTATION_90, new float[]{S2, 0, 0, S2}, out);
        check(near(out[0], 0) && near(out[1], 0) && near(out[2], 0) && near(Math.abs(out[3]), 1),
              "ROTATION_90 cancels +90° Z natural attitude to identity");

        // Device rotated -90° CW in world space -> q_dev = (cos 45°, 0, 0, -sin 45°).
        // At ROTATION_270 the screen aligns with world -> identity.
        MotionAxes.remapQuaternion(MotionAxes.ROTATION_270, new float[]{S2, 0, 0, -S2}, out);
        check(near(out[0], 0) && near(out[1], 0) && near(out[2], 0) && near(Math.abs(out[3]), 1),
              "ROTATION_270 cancels -90° Z natural attitude to identity");

        // Device rotated 180° in world space -> q_dev = (0, 0, 0, 1).
        // At ROTATION_180 the screen aligns with world -> identity (sign +/-1).
        MotionAxes.remapQuaternion(MotionAxes.ROTATION_180, new float[]{0, 0, 0, 1}, out);
        check(near(out[0], 0) && near(out[1], 0) && near(out[2], 0) && near(Math.abs(out[3]), 1),
              "ROTATION_180 cancels 180° Z natural attitude to identity");

        // Mixed-axis attitude verification: pitch +90° around natural X -> q_dev = (c, c, 0, 0),
        // which maps natural (+X, +Y, +Z) -> world (+X, +Z, -Y).
        // For every display rotation, rotating screen basis vectors e_x, e_y, e_z by q_screen
        // must match rotating their natural counterparts by q_dev:
        //   ROTATION_90:  screen +X = nat -Y -> -Z_w; screen +Y = nat +X -> +X_w; screen +Z = nat +Z -> -Y_w
        //   ROTATION_180: screen +X = nat -X -> -X_w; screen +Y = nat -Y -> -Z_w; screen +Z = nat +Z -> -Y_w
        //   ROTATION_270: screen +X = nat +Y -> +Z_w; screen +Y = nat -X -> -X_w; screen +Z = nat +Z -> -Y_w
        float[] pitchX90 = {S2, S2, 0, 0};
        checkScreenBasis(MotionAxes.ROTATION_0,   pitchX90,  1,  0,  0,   0,  0,  1,   0, -1,  0);
        checkScreenBasis(MotionAxes.ROTATION_90,  pitchX90,  0,  0, -1,   1,  0,  0,   0, -1,  0);
        checkScreenBasis(MotionAxes.ROTATION_180, pitchX90, -1,  0,  0,   0,  0, -1,   0, -1,  0);
        checkScreenBasis(MotionAxes.ROTATION_270, pitchX90,  0,  0,  1,  -1,  0,  0,   0, -1,  0);

        // Arbitrary unit quaternion preserves unit norm across every rotation.
        float[] q = {0.5f, 0.5f, 0.5f, 0.5f};
        for (int rot = 0; rot <= 3; ++rot) {
            MotionAxes.remapQuaternion(rot, q, out);
            float norm2 = out[0] * out[0] + out[1] * out[1] + out[2] * out[2] + out[3] * out[3];
            check(near(norm2, 1f), "rotation " + rot + " preserves quaternion unit norm");
        }
    }

    private static void checkScreenBasis(
            int rot, float[] qDev,
            float ex0, float ex1, float ex2,
            float ey0, float ey1, float ey2,
            float ez0, float ez1, float ez2) {
        float[] out = new float[10];
        MotionAxes.remapQuaternion(rot, qDev, out);
        float x = out[0], y = out[1], z = out[2], w = out[3];
        // Columns of rotation matrix R(q) = images of screen basis e_x, e_y, e_z in world space.
        float rx0 = 1 - 2 * (y * y + z * z), rx1 = 2 * (x * y + w * z), rx2 = 2 * (x * z - w * y);
        float ry0 = 2 * (x * y - w * z),     ry1 = 1 - 2 * (x * x + z * z), ry2 = 2 * (y * z + w * x);
        float rz0 = 2 * (x * z + w * y),     rz1 = 2 * (y * z - w * x),     rz2 = 1 - 2 * (x * x + y * y);
        check(near(rx0, ex0) && near(rx1, ex1) && near(rx2, ex2) &&
              near(ry0, ey0) && near(ry1, ey1) && near(ry2, ey2) &&
              near(rz0, ez0) && near(rz1, ez1) && near(rz2, ez2),
              "mixed-axis pitchX90 rotation " + rot + " maps screen basis to expected world axes");
    }

    private static boolean nearDeg(float got, float want) {
        float d = Math.abs(got - want) % 360f;
        if (d > 180f) d = 360f - d;
        return d < 1e-2f;
    }

    private static void testEnuToNwuAndCompassHeading() {
        float[] enu = new float[4];
        float[] nwu = new float[4];

        // 1. Flat face-up pointing Magnetic North (ENU identity [w=1, 0, 0, 0]):
        //    - Heading must be 0°.
        //    - In iOS NWU (+X=North, +Y=West, +Z=Up), locationd's Row 0 of R(q_nwu)
        //      (Magnetic North in device frame) must point along +Y_screen (0, +1, 0),
        //      and -Row 2 (gravity in device frame) must be (0, 0, -1).
        MotionAxes.remapQuaternion(MotionAxes.ROTATION_0, new float[]{1, 0, 0, 0}, enu);
        MotionAxes.enuToNwuQuaternion(enu, nwu);
        check(nearDeg(MotionAxes.headingFromEnuQuaternion(enu), 0f), "flat North heading is 0°");
        float qx = nwu[0], qy = nwu[1], qz = nwu[2], qw = nwu[3];
        float northDevX = 1f - 2f * (qy * qy + qz * qz);
        float northDevY = 2f * (qx * qy - qw * qz);
        float northDevZ = 2f * (qx * qz + qw * qy);
        float gravDevX = -2f * (qx * qz - qw * qy);
        float gravDevY = -2f * (qy * qz + qw * qx);
        float gravDevZ = -(1f - 2f * (qx * qx + qy * qy));
        check(near(northDevX, 0f) && near(northDevY, 1f) && near(northDevZ, 0f),
              "NWU attitude Row 0 places Magnetic North along +Y_screen");
        check(near(gravDevX, 0f) && near(gravDevY, 0f) && near(gravDevZ, -1f),
              "NWU attitude -Row 2 places gravity along -Z_screen when flat face-up");

        // 2. Flat face-up rotated clockwise to East (90°), South (180°), West (270°):
        //    Turning phone CW by H around +Z corresponds to q_dev = (cos(-H/2), 0, 0, sin(-H/2)).
        float[] headings = {0f, 45f, 90f, 135f, 180f, 225f, 270f, 315f};
        for (float h : headings) {
            double half = Math.toRadians(-h * 0.5);
            float[] qDev = {(float) Math.cos(half), 0f, 0f, (float) Math.sin(half)};
            MotionAxes.remapQuaternion(MotionAxes.ROTATION_0, qDev, enu);
            MotionAxes.enuToNwuQuaternion(enu, nwu);
            float norm2 = nwu[0] * nwu[0] + nwu[1] * nwu[1] + nwu[2] * nwu[2] + nwu[3] * nwu[3];
            check(near(norm2, 1f), "NWU quaternion preserves unit norm at " + h + "°");
            check(nearDeg(MotionAxes.headingFromEnuQuaternion(enu), h),
                  "flat compass heading matches " + h + "°");
        }

        // 3. Upright 90° portrait (user holding phone vertically looking at screen):
        //    q_enu = q_z(-H) * q_x(+90°). Sightline out of back camera (-Z_screen) points along H,
        //    and screen +Y points straight up (+Z_world).
        for (float h : new float[]{0f, 45f, 90f, 180f, 270f}) {
            double half = Math.toRadians(-h * 0.5);
            float cz = (float) Math.cos(half), sz = (float) Math.sin(half);
            float[] qUpright = {cz * S2, cz * S2, sz * S2, sz * S2};
            MotionAxes.remapQuaternion(MotionAxes.ROTATION_0, qUpright, enu);
            float screenYWorldZ = 2f * (enu[1] * enu[2] + enu[3] * enu[0]);
            check(near(screenYWorldZ, 1f),
                  "upright 90° portrait screen +Y points upward at " + h + "°");
            check(nearDeg(MotionAxes.headingFromEnuQuaternion(enu), h),
                  "upright 90° portrait compass heading avoids gimbal lock at " + h + "°");
        }

        // 4. Verify R_z(-90 deg) ENU -> NWU conversion preserves device-frame gravity [0, 0, -1]
        //    identically across arbitrary 3D pitch/roll/yaw attitudes.
        float[] tilted = {0.8535534f, 0.3535534f, 0.3535534f, 0.1464466f};
        MotionAxes.remapQuaternion(MotionAxes.ROTATION_0, tilted, enu);
        MotionAxes.enuToNwuQuaternion(enu, nwu);
        float ex = enu[0], ey = enu[1], ez = enu[2], ew = enu[3];
        float nx = nwu[0], ny = nwu[1], nz = nwu[2], nw = nwu[3];
        float gEnuX = -2f * (ex * ez - ew * ey);
        float gEnuY = -2f * (ey * ez + ew * ex);
        float gEnuZ = -(1f - 2f * (ex * ex + ey * ey));
        float gNwuX = -2f * (nx * nz - nw * ny);
        float gNwuY = -2f * (ny * nz + nw * nx);
        float gNwuZ = -(1f - 2f * (nx * nx + ny * ny));
        check(near(gEnuX, gNwuX) && near(gEnuY, gNwuY) && near(gEnuZ, gNwuZ),
              "ENU -> NWU preserves device-frame gravity vector identically");
    }

    private static void testGnssCourseAndSpeedFilter() {
        check(near(MotionAxes.filterSpeed(false, 5f), -1f), "missing speed reports -1");
        check(near(MotionAxes.filterSpeed(true, 0.2f), 0.2f), "valid low speed is preserved");
        check(near(MotionAxes.filterSpeed(true, 3.5f), 3.5f), "moving speed passes through");
        check(near(MotionAxes.filterCourse(true, 180f, true, 0.2f), -1f),
              "low-speed bearing is suppressed while low speed survives");

        // Stationary or slow walk (< 1.0 m/s): stale Android bearing must NOT override compass heading.
        check(near(MotionAxes.filterCourse(true, 247f, true, 0f), -1f),
              "stationary stale Android bearing is suppressed (-1) so map apps use compass heading");
        check(near(MotionAxes.filterCourse(true, 132f, true, 0.6f), -1f),
              "sub-1 m/s noisy bearing is suppressed (-1)");
        check(near(MotionAxes.filterCourse(true, 90f, false, 0f), -1f),
              "bearing without speed is suppressed (-1)");
        check(near(MotionAxes.filterCourse(false, 90f, true, 8f), -1f),
              "missing bearing reports -1");
        check(near(MotionAxes.filterCourse(true, 275.5f, true, 1.5f), 275.5f),
              "moving >= 1.0 m/s emits normalized true course");
        check(near(MotionAxes.filterCourse(true, -15f, true, 5.0f), 345f),
              "negative bearing wraps to [0, 360)");

        // Compass calibration gating + startup window before TYPE_MAGNETIC_FIELD reports accuracy.
        float[] accOut = new float[1];
        check(MotionAxes.compassCalibration(3, false, 3, -1f, accOut) == 0,
              "uncalibrated mag default HIGH without heading estimate is suppressed");
        check(MotionAxes.compassCalibration(3, false, 3, -1f, false, accOut) == 0,
              "device without calibrated mag never promotes startup fallback");
        check(MotionAxes.compassCalibration(-1, true, 3, -1f, false, accOut) == 4 && near(accOut[0], 15f),
              "startup window before calibrated mag callback bridges HIGH rotation accuracy");
        check(MotionAxes.compassCalibration(0, true, 3, -1f, true, accOut) == 0,
              "explicit unreliable calibrated mag suppresses after callback");
        check(MotionAxes.compassCalibration(0, true, 3, 0.1f, true, accOut) == 0,
              "unreliable calibrated mag suppresses even with heading estimate");
        check(MotionAxes.compassCalibration(3, true, 3, -1f, true, accOut) == 5 && near(accOut[0], 10f),
              "calibrated mag HIGH maps to level 5 / 10 deg");
        check(MotionAxes.compassCalibration(3, false, 3, (float) Math.toRadians(20.0), accOut) == 4
                  && near(accOut[0], 20f),
              "explicit 20 deg heading estimate maps to level 4 even without calibrated mag");
        // Calibrated mag registration failure (hasCalMag = false even when sensor exists):
        check(MotionAxes.compassCalibration(-1, false, 3, -1f, false, accOut) == 0,
              "cal mag registration failure without heading estimate suppresses startup fallback");
        check(MotionAxes.compassCalibration(-1, false, 3, (float) Math.toRadians(18.0), false, accOut) == 4
                  && near(accOut[0], 18f),
              "cal mag registration failure with explicit 18 deg heading estimate uses estimate");
    }

    public static void main(String[] args) {
        testVectorRemap();
        testFlatFromGravity();
        testIdleSampling();
        testUserAcceleration();
        testIdleFlush();
        testTrailingRawCoalesce();
        testFoldingDisplay();
        testQuaternionRemap();
        testEnuToNwuAndCompassHeading();
        testGnssCourseAndSpeedFilter();
        if (failures > 0) {
            System.err.println(failures + " failed");
            System.exit(1);
        }
        System.out.println("all passed");
    }
}
