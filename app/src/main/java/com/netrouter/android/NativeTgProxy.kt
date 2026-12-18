package com.netrouter.android

import com.sun.jna.Library
import com.sun.jna.Native
import com.sun.jna.Pointer

interface TgProxyLibrary : Library {
    companion object {
        val INSTANCE: TgProxyLibrary by lazy {
            Native.load("tgwsproxy", TgProxyLibrary::class.java)
        }
    }

    fun StartProxy(host: String, port: Int, dcIps: String, secret: String, verbose: Int): Int
    fun StopProxy(): Int
    fun SetCfProxyCacheDir(cacheDir: String)
    fun SetCfProxyConfig(enabled: Int, priority: Int, userDomain: String)
    fun SetCfMediaEnabled(enabled: Int)
    fun GetSecretWithPrefix(): Pointer?
    fun FreeString(p: Pointer)
}

object NativeTgProxy {
    fun setCfProxyCacheDir(cacheDir: String) {
        TgProxyLibrary.INSTANCE.SetCfProxyCacheDir(cacheDir)
    }

    fun setCfProxyConfig(enabled: Boolean, priority: Boolean, userDomain: String = "") {
        TgProxyLibrary.INSTANCE.SetCfProxyConfig(
            if (enabled) 1 else 0,
            if (priority) 1 else 0,
            userDomain
        )
    }

    fun setCfMediaEnabled(enabled: Boolean) {
        TgProxyLibrary.INSTANCE.SetCfMediaEnabled(if (enabled) 1 else 0)
    }

    fun start(host: String = "127.0.0.1", port: Int, secret: String, verbose: Boolean = false): Int {
        return TgProxyLibrary.INSTANCE.StartProxy(host, port, "", secret, if (verbose) 1 else 0)
    }

    fun stop(): Int = TgProxyLibrary.INSTANCE.StopProxy()

    fun getSecretWithPrefix(): String? {
        val ptr = TgProxyLibrary.INSTANCE.GetSecretWithPrefix() ?: return null
        return try {
            ptr.getString(0)
        } finally {
            TgProxyLibrary.INSTANCE.FreeString(ptr)
        }
    }
}
