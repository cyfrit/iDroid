// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

/** First usable Camera2 source for each guest lens, in Android's enumeration order. */
final class CameraSelection<T> {
    enum Request { INVENTORY, FRONT, BACK, WIDE, PREFER_WIDE }

    private final Request request;
    T front, back, wide;

    CameraSelection(Request request) { this.request = request; }

    boolean needs(boolean frontFacing, boolean hasWideZoom) {
        if (frontFacing) return front == null && (request == Request.FRONT || request == Request.INVENTORY);
        if (request == Request.FRONT) return false;
        if (request == Request.BACK) return back == null;
        if (request != Request.WIDE && back == null) return true;
        // A logical camera with sub-1x zoom need not be the first rear camera.
        return wide == null && hasWideZoom;
    }

    void add(T camera, boolean frontFacing, boolean hasWideZoom) {
        if (frontFacing) {
            if (front == null) front = camera;
        } else {
            if (back == null) back = camera;
            if (wide == null && hasWideZoom) wide = camera;
        }
    }

    boolean complete() {
        switch (request) {
            case INVENTORY: return front != null && back != null && wide != null;
            case FRONT: return front != null;
            case BACK: return back != null;
            default: return wide != null;
        }
    }

    T selected() {
        switch (request) {
            case FRONT: return front;
            case BACK: return back;
            case WIDE: return wide;
            case PREFER_WIDE: return wide != null ? wide : back;
            default: throw new IllegalStateException("inventory has no single camera");
        }
    }
}
