// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Objects;

/**
 * Non-buffering wrapper that routes single-byte {@link #read()} calls through
 * {@link InputStream#read(byte[], int, int)}.
 *
 * <p>Android's {@code LocalSocketImpl$SocketInputStream.read()} enters JNI {@code socket_read()},
 * which calls {@code jniThrowIOException()} a second time after {@code socket_read_all()} has
 * already thrown on a socket error (such as {@code ECONNRESET} or {@code EAGAIN}). With CheckJNI
 * enabled (including debuggable APKs), calling {@code NewStringUTF} with a pending exception
 * aborts the process. The byte-array path ({@code socket_readba()}) does not double-throw and
 * preserves exact 1-byte read boundaries, including {@code SCM_RIGHTS} ancillary file descriptors.
 */
final class LocalSocketInput extends FilterInputStream {
    LocalSocketInput(InputStream in) {
        super(Objects.requireNonNull(in));
    }

    @Override
    public int read() throws IOException {
        byte[] one = new byte[1];
        while (true) {
            int n = in.read(one, 0, 1);
            if (n < 0) return -1;
            if (n > 0) return one[0] & 0xff;
        }
    }
}
