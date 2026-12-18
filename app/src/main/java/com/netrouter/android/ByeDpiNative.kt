package com.netrouter.android

object ByeDpiNative {
    init {
        System.loadLibrary("byedpi")
    }

    @JvmStatic
    external fun jniStartProxy(args: Array<String>): Int

    @JvmStatic
    external fun jniStopProxy(): Int
}
