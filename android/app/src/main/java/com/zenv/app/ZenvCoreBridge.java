// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 ashroxy
package com.zenv.app;

public final class ZenvCoreBridge {
    private static final boolean LIBRARY_LOADED;

    static {
        boolean loaded;
        try {
            System.loadLibrary("zenv_jni");
            loaded = true;
        } catch (UnsatisfiedLinkError err) {
            loaded = false;
        }
        LIBRARY_LOADED = loaded;
    }

    private ZenvCoreBridge() {}

    public static boolean isAvailable() {
        return LIBRARY_LOADED;
    }

    public static String dispatch(String requestJson) {
        if (!LIBRARY_LOADED) {
            return "{\"ok\":false,\"error\":\"native zenv_jni library not loaded\"}";
        }
        return nativeDispatch(requestJson);
    }

    private static native String nativeDispatch(String requestJson);
}
