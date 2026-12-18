package com.netrouter.android

import com.sun.jna.Callback
import com.sun.jna.Library
import com.sun.jna.Native
import com.sun.jna.Pointer

interface ProtectSocketCallback : Callback {
    fun invoke(fd: Int): Int
}

interface NetRouterLibrary : Library {
    companion object {
        val INSTANCE: NetRouterLibrary by lazy {
            Native.load("netrouter", NetRouterLibrary::class.java)
        }
    }

    fun netrouter_start(configJson: String): Int
    fun netrouter_update_config(configJson: String): Int
    fun netrouter_stop(): Int
    fun netrouter_get_stats(): Pointer?
    fun netrouter_get_logs(): Pointer?
    fun netrouter_free_string(ptr: Pointer)
    fun netrouter_set_protect_cb(cb: ProtectSocketCallback?)
}

data class RouterStats(
    val connectionsTotal: Long = 0,
    val connectionsActive: Long = 0,
    val routedDirect: Long = 0,
    val routedDpiBypass: Long = 0,
    val routedUpstream: Long = 0,
    val routedBlocked: Long = 0,
    val connectionsFailed: Long = 0,
    val bytesUp: Long = 0,
    val bytesDown: Long = 0,
)

object NativeRouter {
    // Keep a strong reference so JNA callback isn't garbage-collected.
    @Volatile
    private var activeProtectCallback: ProtectSocketCallback? = null

    fun setProtectCallback(protectFn: ((Int) -> Boolean)?) {
        val cb = if (protectFn != null) {
            object : ProtectSocketCallback {
                override fun invoke(fd: Int): Int = if (protectFn(fd)) 1 else 0
            }
        } else {
            null
        }
        activeProtectCallback = cb
        NetRouterLibrary.INSTANCE.netrouter_set_protect_cb(cb)
    }

    fun start(configJson: String): Int = NetRouterLibrary.INSTANCE.netrouter_start(configJson)

    fun updateConfig(configJson: String): Int =
        NetRouterLibrary.INSTANCE.netrouter_update_config(configJson)

    fun stop(): Int {
        activeProtectCallback = null
        NetRouterLibrary.INSTANCE.netrouter_set_protect_cb(null)
        return NetRouterLibrary.INSTANCE.netrouter_stop()
    }

    fun getStatsJson(): String {
        val ptr = NetRouterLibrary.INSTANCE.netrouter_get_stats() ?: return "{}"
        return try {
            ptr.getString(0)
        } finally {
            NetRouterLibrary.INSTANCE.netrouter_free_string(ptr)
        }
    }

    fun getLogsJson(): String {
        val ptr = NetRouterLibrary.INSTANCE.netrouter_get_logs() ?: return "[]"
        return try {
            ptr.getString(0)
        } finally {
            NetRouterLibrary.INSTANCE.netrouter_free_string(ptr)
        }
    }
}
