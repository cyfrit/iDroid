// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

/** Timing decisions for guest startup and shutdown. */
final class BootWait {
    private BootWait() {}

    // A boot shown through the readiness timeout may never have a home-ready marker.
    // A replacement connection to that boot should show it immediately.
    static boolean panelReady(boolean connected, boolean ready, boolean bootShown,
                              long connectedMs, long timeoutMs) {
        return connected && (ready || bootShown || connectedMs >= timeoutMs);
    }

    // Only the watcher that still owns the boot may consume a complete marker.
    static String rebootRequest(File marker) {
        try {
            String word = new String(Files.readAllBytes(marker.toPath()), StandardCharsets.US_ASCII).trim();
            if ("halt".equals(word) || "restart".equals(word)) return word;
        } catch (IOException ignored) {
            // launchd may not have written the marker yet.
        }
        return null;
    }

    // Without a launchd identity we can only probe the panel. It can disappear
    // several seconds before launchd calls reboot(), or come back on its own.
    static final class PanelLoss {
        static final long GRACE_MS = 15_000;
        private long missingSince = -1;

        boolean ended(boolean answering, long now, File marker) {
            if (answering) {
                missingSince = -1;
                return false;
            }
            if (missingSince < 0) missingSince = now;
            return now - missingSince >= GRACE_MS || rebootRequest(marker) != null;
        }
    }

    /** Short boot helpers can finish well inside Android's 100 ms timed Process.waitFor poll. */
    static boolean exited(Process p, int seconds) throws InterruptedException {
        return await(p, seconds, null);
    }

    // For fwprep, wait for exit. For gpu-host, wait for its own readiness line while
    // it is still alive. Back off to the old polling interval for slow starts.
    static boolean await(Process p, int seconds, BooleanSupplier ready) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(seconds);
        long step = TimeUnit.MILLISECONDS.toNanos(8);
        for (;;) {
            if (ready != null && ready.getAsBoolean()) return p.isAlive();
            long left = deadline - System.nanoTime();
            if (left <= 0) return ready == null && !p.isAlive();
            if (p.waitFor(Math.min(left, step), TimeUnit.NANOSECONDS)) return ready == null;
            step = Math.min(step * 2, TimeUnit.MILLISECONDS.toNanos(100));
        }
    }

    /** Exponential reconnect delay (10 ms doubling up to maxMs) so host links attach quickly at boot. */
    static long retryDelayMs(int attempt, long maxMs) {
        if (maxMs <= 0) return 0;
        int shift = Math.max(0, Math.min(attempt, 10));
        return Math.min(10L << shift, maxMs);
    }

    /** Waits until {@code worker} exits, retrying across interrupts and restoring the interrupt flag afterwards. */
    static void joinUninterruptibly(Thread worker) {
        boolean interrupted = false;
        while (true) {
            try {
                worker.join();
                break;
            } catch (InterruptedException e) {
                interrupted = true;
            }
        }
        if (interrupted) Thread.currentThread().interrupt();
    }
}
