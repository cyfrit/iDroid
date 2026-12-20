// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;

public final class LocalSocketInputTest {
    private static final class StubStream extends InputStream {
        private final byte[] data;
        private final IOException failAtEnd;
        int pos;
        int zeroReturns;
        int arrayReads;
        int lastReadLen = -1;
        int avail;
        boolean closed;

        StubStream(byte[] data, IOException failAtEnd) {
            this.data = data;
            this.failAtEnd = failAtEnd;
        }

        @Override
        public int read() throws IOException {
            throw new AssertionError("0-arg LocalSocket InputStream.read() must not be called");
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            arrayReads++;
            lastReadLen = len;
            if (len == 0) return 0;
            if (zeroReturns > 0) {
                zeroReturns--;
                return 0;
            }
            if (pos >= data.length) {
                if (failAtEnd != null) throw failAtEnd;
                return -1;
            }
            int n = Math.min(len, data.length - pos);
            System.arraycopy(data, pos, b, off, n);
            pos += n;
            return n;
        }

        @Override
        public int available() {
            return avail;
        }

        @Override
        public void close() {
            closed = true;
        }
    }

    public static void main(String[] args) throws IOException {
        // Unsigned single-byte values, exact 1-byte reads (no buffering), EOF, and close.
        byte[] sample = {0x00, 0x01, 0x7f, (byte) 0x80, (byte) 0xfe, (byte) 0xff};
        int[] expected = {0, 1, 127, 128, 254, 255};
        StubStream raw = new StubStream(sample, null);
        try (LocalSocketInput in = new LocalSocketInput(raw)) {
            for (int i = 0; i < expected.length; i++) {
                int v = in.read();
                if (v != expected[i])
                    throw new AssertionError("byte " + i + ": got " + v + ", want " + expected[i]);
                if (raw.lastReadLen != 1 || raw.pos != i + 1)
                    throw new AssertionError("must read exactly 1 byte without buffering");
            }
            if (in.read() != -1) throw new AssertionError("expected EOF");
            if (raw.arrayReads != sample.length + 1)
                throw new AssertionError("unexpected read count: " + raw.arrayReads);
        }
        if (!raw.closed) throw new AssertionError("close did not delegate");

        // Transient 0-byte returns from read(byte[], int, int) are retried.
        StubStream flaky = new StubStream(new byte[]{(byte) 0xab}, null);
        flaky.zeroReturns = 2;
        try (LocalSocketInput in = new LocalSocketInput(flaky)) {
            if (in.read() != 0xab || flaky.arrayReads != 3)
                throw new AssertionError("retry after 0-byte read failed");
        }

        // Socket errors propagate from read(byte[], int, int) without touching 0-arg read().
        IOException reset = new IOException("Connection reset by peer");
        StubStream failing = new StubStream(new byte[0], reset);
        try (LocalSocketInput in = new LocalSocketInput(failing)) {
            try {
                in.read();
                throw new AssertionError("expected IOException");
            } catch (IOException caught) {
                if (caught != reset) throw new AssertionError("unexpected IOException: " + caught);
            }
        }

        // DataInputStream methods avoid 0-arg read() and preserve exact byte boundaries for SCM_RIGHTS.
        byte[] wire = {0x01, 0x12, 0x34, 0x56, 0x78, (byte) 0xde, (byte) 0xad, 0x41, 0x42};
        StubStream framed = new StubStream(wire, null);
        try (DataInputStream dis = new DataInputStream(new LocalSocketInput(framed))) {
            if (dis.readUnsignedByte() != 1 || framed.pos != 1)
                throw new AssertionError("mode byte read did not stop at 1-byte boundary");
            if (dis.readInt() != 0x12345678 || framed.pos != 5)
                throw new AssertionError("readInt mismatch");
            if (dis.readUnsignedShort() != 0xdead || framed.pos != 7)
                throw new AssertionError("readUnsignedShort mismatch");
            byte[] tail = new byte[2];
            dis.readFully(tail);
            if (tail[0] != 0x41 || tail[1] != 0x42 || framed.pos != 9)
                throw new AssertionError("readFully mismatch");
        }

        // Bulk read(byte[], int, int) and available() delegate directly.
        StubStream bulk = new StubStream(new byte[]{10, 20, 30, 40}, null);
        bulk.avail = 4;
        try (LocalSocketInput in = new LocalSocketInput(bulk)) {
            if (in.available() != 4) throw new AssertionError("available mismatch");
            byte[] buf = new byte[6];
            int n = in.read(buf, 2, 3);
            if (n != 3 || bulk.lastReadLen != 3 || buf[2] != 10 || buf[3] != 20 || buf[4] != 30)
                throw new AssertionError("bulk read mismatch");
        }

        try {
            new LocalSocketInput(null);
            throw new AssertionError("expected NullPointerException");
        } catch (NullPointerException ignored) {
        }
    }
}
