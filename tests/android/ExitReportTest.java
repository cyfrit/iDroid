// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import android.content.Context;
import android.content.ContextWrapper;
import android.content.SharedPreferences;
import java.io.File;
import java.nio.file.Files;

// Run with app_process against the panel APK.
public class ExitReportTest extends ContextWrapper {
    private static final class SaveAttempt extends RuntimeException {}
    private final File dir;

    ExitReportTest(File dir) {
        super(null);
        this.dir = dir;
    }

    @Override public Context getApplicationContext() { return this; }
    @Override public File getFilesDir() { return dir; }
    @Override public SharedPreferences getSharedPreferences(String name, int mode) {
        if (!"guest-exit".equals(name)) throw new AssertionError(name);
        throw new SaveAttempt();
    }

    private boolean records(int code) throws Exception {
        Process child = new ProcessBuilder("/system/bin/sh", "-c", "exit " + code).start();
        if (child.waitFor() != code) throw new AssertionError();
        // Finish synchronously before the watcher can take the lock.
        synchronized (Kernel.class) {
            ExitReport.watch(this, child);
            try {
                ExitReport.finish();
                return false;
            } catch (SaveAttempt expected) {
                return true;
            }
        }
    }

    public static void main(String[] args) throws Exception {
        File tmp = Files.createTempDirectory("guest-end").toFile();
        try {
            File marker = new File(tmp, "ikernel.reboot");
            for (String word : new String[]{"halt", "restart"}) {
                Kernel.End end = word.equals("halt") ? Kernel.End.HALT : Kernel.End.RESTART;
                Files.write(marker.toPath(), (word + "\n").getBytes(java.nio.charset.StandardCharsets.US_ASCII));
                // No child status after reattaching. A marker belongs to one boot only.
                if (Kernel.takeEnd(marker, -1) != end || marker.exists()) throw new AssertionError(word);
                if (Kernel.takeEnd(marker, -1) != Kernel.End.UNKNOWN) throw new AssertionError();
                if (Kernel.takeEnd(marker, word.equals("halt") ? 'H' : 'R') != end) throw new AssertionError();
            }
            ExitReportTest test = new ExitReportTest(tmp);
            for (int code : new int[]{0, 'H', 'R', 1, 134, 139}) {
                boolean saved = test.records(code);
                System.out.println(code + " saved=" + saved);
                if (saved != (code != 0 && code != 'H' && code != 'R')) throw new AssertionError(code);
            }
        } finally {
            tmp.delete();
        }
    }
}
