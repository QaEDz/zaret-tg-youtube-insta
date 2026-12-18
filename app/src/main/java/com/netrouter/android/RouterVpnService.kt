package com.netrouter.android

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import hev.htproxy.TProxyService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

class RouterVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.netrouter.android.START"
        const val ACTION_STOP = "com.netrouter.android.STOP"
        const val ACTION_RELOAD = "com.netrouter.android.RELOAD"
        private const val CHANNEL_ID = "netrouter_vpn"
        private const val NOTIFICATION_ID = 42

        private val _isRunning = MutableStateFlow(false)
        val isRunning: StateFlow<Boolean> = _isRunning

        private val _tgRunning = MutableStateFlow(false)
        val tgRunning: StateFlow<Boolean> = _tgRunning

        private val _tgLink = MutableStateFlow("")
        val tgLink: StateFlow<String> = _tgLink

        private val _tunnelRunning = MutableStateFlow(false)
        val tunnelRunning: StateFlow<Boolean> = _tunnelRunning

        private val _byedpiRunning = MutableStateFlow(false)
        val byedpiRunning: StateFlow<Boolean> = _byedpiRunning

        private val _stats = MutableStateFlow(RouterStats())
        val stats: StateFlow<RouterStats> = _stats

        private val _logs = MutableStateFlow<List<String>>(emptyList())
        val logs: StateFlow<List<String>> = _logs

        private val _statusMessage = MutableStateFlow("Остановлен")
        val statusMessage: StateFlow<String> = _statusMessage
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var tunInterface: ParcelFileDescriptor? = null
    private var pollJob: Job? = null
    private var byedpiThread: Thread? = null

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopRouter()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_RELOAD -> {
                val settings = SettingsStore(this).load()
                if (_isRunning.value) {
                    val code = NativeRouter.updateConfig(settings.toRustConfigJson())
                    _statusMessage.value = if (code == 0) "Конфиг обновлён" else "Ошибка обновления ($code)"
                }
                return START_STICKY
            }
            else -> {
                startRouter()
                return START_STICKY
            }
        }
    }

    private fun startRouter() {
        if (_isRunning.value) return
        val settings = SettingsStore(this).load()

        startForeground(NOTIFICATION_ID, buildNotification("Запуск сервисов…"))

        // 1. Start built-in Telegram MTProto WS proxy (tg-ws-proxy engine)
        var tgStarted = false
        var activeTgLink = settings.tgProxyLink()
        if (settings.tgEnabled) {
            runCatching {
                NativeTgProxy.setCfProxyCacheDir(cacheDir.absolutePath)
                NativeTgProxy.setCfProxyConfig(settings.tgCfEnabled, true, "")
                NativeTgProxy.setCfMediaEnabled(settings.tgCfMedia)
                val tgRc = NativeTgProxy.start("127.0.0.1", settings.tgPort, settings.tgSecret, false)
                if (tgRc == 0) {
                    tgStarted = true
                    val prefixed = NativeTgProxy.getSecretWithPrefix()
                    if (!prefixed.isNullOrBlank()) {
                        activeTgLink = "tg://proxy?server=127.0.0.1&port=${settings.tgPort}&secret=$prefixed"
                    }
                }
            }.onFailure { err ->
                _statusMessage.value = "Ошибка TG-движка: ${err.message}"
            }
        }
        _tgRunning.value = tgStarted
        _tgLink.value = activeTgLink

        // 1b. Start embedded ByeDPI engine (127.0.0.1:byedpiPort) for YouTube / Discord
        if (settings.dpiEnabled) {
            val extraArgs = settings.byedpiArgs
                .trim()
                .split(Regex("\\s+"))
                .filter { it.isNotEmpty() }
            val argv = (listOf("ciadpi", "-i", "127.0.0.1", "-p", settings.byedpiPort.toString()) + extraArgs)
                .toTypedArray()
            _byedpiRunning.value = true
            byedpiThread = Thread({
                runCatching { ByeDpiNative.jniStartProxy(argv) }
                _byedpiRunning.value = false
            }, "byedpi-worker").apply {
                isDaemon = true
                start()
            }
            runCatching { Thread.sleep(150) }
        } else {
            _byedpiRunning.value = false
        }

        // 2. Register VpnService.protect(fd) so Rust outbound sockets never loop into TUN.
        NativeRouter.setProtectCallback { fd -> protect(fd) }

        // 3. Start the Rust SOCKS5 router engine (YouTube / Discord / Instagram).
        val rc = NativeRouter.start(settings.toRustConfigJson())
        if (rc != 0) {
            _statusMessage.value = "Ошибка запуска Rust-ядра (код $rc)"
            if (tgStarted) runCatching { NativeTgProxy.stop() }
            _tgRunning.value = false
            NativeRouter.setProtectCallback(null)
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }

        // 4. Establish TUN interface with split tunneling by app package.
        try {
            val builder = Builder()
                .setSession("zaret-tg-youtube-insta")
                .setMtu(1500)
                .addAddress("10.233.233.1", 30)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("1.1.1.1")
                .addDnsServer("8.8.8.8")

            // Always exclude ourselves so both libnetrouter and libtgwsproxy bypass the TUN.
            runCatching { builder.addDisallowedApplication(packageName) }

            val targetPkgs = settings.allowedPackages().filter { isPackageInstalled(it) }
            if (targetPkgs.isNotEmpty()) {
                targetPkgs.forEach { pkg ->
                    runCatching { builder.addAllowedApplication(pkg) }
                }
            } else {
                // No target apps detected yet — exclude Telegram so it uses local MTProto directly.
                settings.excludedTelegramPackages().forEach { pkg ->
                    if (isPackageInstalled(pkg)) {
                        runCatching { builder.addDisallowedApplication(pkg) }
                    }
                }
            }

            val pfd = builder.establish()
                ?: throw IllegalStateException("VpnService.Builder.establish() returned null")
            tunInterface = pfd

            // 5. Start hev-socks5-tunnel to forward raw IP packets from TUN fd -> 127.0.0.1:listenPort
            val configFile = File(filesDir, "hev-tunnel.yml")
            configFile.writeText(
                """
                tunnel:
                  mtu: 1500
                socks5:
                  port: ${settings.listenPort}
                  address: 127.0.0.1
                  udp: 'udp'
                """.trimIndent()
            )

            val tunnelOk = try {
                TProxyService.TProxyStartService(configFile.absolutePath, pfd.fd)
            } catch (t: Throwable) {
                throw IllegalStateException("hev-socks5-tunnel failed: ${t.message}", t)
            }
            if (!tunnelOk) {
                throw IllegalStateException("TProxyStartService returned false")
            }
            _tunnelRunning.value = true

            _isRunning.value = true
            val parts = mutableListOf<String>()
            if (tgStarted) parts.add("TG :${settings.tgPort}")
            parts.add("TUN→:${settings.listenPort}")
            if (targetPkgs.isNotEmpty()) parts.add("приложений: ${targetPkgs.size}")
            val msg = "Активен • " + parts.joinToString(" • ")
            _statusMessage.value = msg
            updateNotification(msg)
            startPolling()
        } catch (e: Exception) {
            _statusMessage.value = "Ошибка TUN: ${e.message}"
            stopRouter()
            stopSelf()
        }
    }

    private fun stopRouter() {
        pollJob?.cancel()
        pollJob = null
        if (_tunnelRunning.value) {
            runCatching { TProxyService.TProxyStopService() }
            _tunnelRunning.value = false
        }
        runCatching { tunInterface?.close() }
        tunInterface = null
        runCatching { NativeRouter.stop() }
        if (_byedpiRunning.value || byedpiThread != null) {
            runCatching { ByeDpiNative.jniStopProxy() }
            byedpiThread = null
            _byedpiRunning.value = false
        }
        if (_tgRunning.value) {
            runCatching { NativeTgProxy.stop() }
            _tgRunning.value = false
        }
        _isRunning.value = false
        if (!_statusMessage.value.startsWith("Ошибка")) {
            _statusMessage.value = "Остановлен"
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    private fun startPolling() {
        pollJob?.cancel()
        pollJob = scope.launch {
            while (_isRunning.value) {
                runCatching {
                    val statsJson = JSONObject(NativeRouter.getStatsJson())
                    _stats.value = RouterStats(
                        connectionsTotal = statsJson.optLong("connections_total"),
                        connectionsActive = statsJson.optLong("connections_active"),
                        routedDirect = statsJson.optLong("routed_direct"),
                        routedDpiBypass = statsJson.optLong("routed_dpi_bypass"),
                        routedUpstream = statsJson.optLong("routed_upstream"),
                        routedBlocked = statsJson.optLong("routed_blocked"),
                        connectionsFailed = statsJson.optLong("connections_failed"),
                        bytesUp = statsJson.optLong("bytes_up"),
                        bytesDown = statsJson.optLong("bytes_down"),
                    )
                    val arr = JSONArray(NativeRouter.getLogsJson())
                    val list = ArrayList<String>(arr.length())
                    for (i in 0 until arr.length()) {
                        list.add(arr.optString(i))
                    }
                    _logs.value = list
                }
                delay(1000)
            }
        }
    }

    private fun isPackageInstalled(pkg: String): Boolean {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                packageManager.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                packageManager.getPackageInfo(pkg, 0)
            }
            true
        } catch (_: PackageManager.NameNotFoundException) {
            false
        }
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.vpn_channel_name),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = getString(R.string.vpn_channel_desc)
            }
            getSystemService(NotificationManager::class.java)?.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, RouterVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_upload_done)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .addAction(android.R.drawable.ic_media_pause, "Стоп", stopIntent)
            .build()
    }

    private fun updateNotification(text: String) {
        getSystemService(NotificationManager::class.java)
            ?.notify(NOTIFICATION_ID, buildNotification(text))
    }

    override fun onRevoke() {
        stopRouter()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopRouter()
        scope.cancel()
        super.onDestroy()
    }
}
