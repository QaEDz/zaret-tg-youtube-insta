package com.netrouter.android

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.security.SecureRandom

data class RouterSettings(
    val listenPort: Int = 10808,
    val tgEnabled: Boolean = true,
    val tgPort: Int = 1443,
    val tgSecret: String = "",
    val tgCfEnabled: Boolean = true,
    val tgCfMedia: Boolean = true,
    val youtubeEnabled: Boolean = true,
    val discordEnabled: Boolean = true,
    val instagramEnabled: Boolean = true,
    val telegramExcluded: Boolean = true,
    val instagramDpiFallback: Boolean = false,
    val dpiEnabled: Boolean = true,
    val dpiSplitPos: Int = 2,
    val dpiSplitSni: Boolean = true,
    val dpiDelayMs: Int = 15,
    val blockQuicUdp443: Boolean = true,
    val byedpiPort: Int = 10809,
    val byedpiArgs: String = "-d1 -d3:5:3+s -r1+s -a1",
    val upstreamEnabled: Boolean = false,
    val upstreamScheme: String = "socks5",
    val upstreamHost: String = "",
    val upstreamPort: Int = 1080,
    val upstreamUser: String = "",
    val upstreamPass: String = "",
    val customRulesText: String = "",
) {
    fun tgSecretWithPrefix(): String {
        val clean = tgSecret.trim().lowercase()
        return if (clean.startsWith("dd") || clean.startsWith("ee")) clean else "dd$clean"
    }

    fun tgProxyLink(): String {
        return "tg://proxy?server=127.0.0.1&port=$tgPort&secret=${tgSecretWithPrefix()}"
    }

    fun toRustConfigJson(): String {
        val customRules = JSONArray()
        customRulesText.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .forEach { line ->
                val parts = line.split("=").map { it.trim() }
                if (parts.size == 2 && parts[0].isNotEmpty()) {
                    val action = when (parts[1].lowercase()) {
                        "dpi", "dpi_bypass" -> "dpi_bypass"
                        "upstream", "upstream_proxy", "proxy" -> "upstream_proxy"
                        "block" -> "block"
                        else -> "direct"
                    }
                    customRules.put(
                        JSONObject()
                            .put("domain_suffix", parts[0])
                            .put("action", action)
                    )
                }
            }

        return JSONObject()
            .put("listen_addr", "127.0.0.1:$listenPort")
            .put("direct_timeout_ms", 8000)
            .put(
                "dpi",
                JSONObject()
                    .put("enabled", dpiEnabled)
                    .put("split_pos", dpiSplitPos)
                    .put("split_sni", dpiSplitSni)
                    .put("delay_ms", dpiDelayMs)
                    .put("split_http_host", true)
                    .put("block_quic_udp_443", blockQuicUdp443)
                    .put("byedpi_port", if (dpiEnabled) byedpiPort else JSONObject.NULL)
            )
            .put(
                "upstream",
                JSONObject()
                    .put("enabled", upstreamEnabled)
                    .put("scheme", upstreamScheme)
                    .put("host", upstreamHost.trim())
                    .put("port", upstreamPort)
                    .put("username", upstreamUser.ifBlank { JSONObject.NULL })
                    .put("password", upstreamPass.ifBlank { JSONObject.NULL })
                    .put("connect_timeout_ms", 8000)
            )
            .put(
                "presets",
                JSONObject()
                    .put("youtube_enabled", youtubeEnabled)
                    .put("discord_enabled", discordEnabled)
                    .put("instagram_enabled", instagramEnabled)
                    .put("instagram_dpi_fallback", instagramDpiFallback)
                    .put("dpi_fallback_to_upstream", false)
            )
            .put("custom_rules", customRules)
            .put(
                "default_action",
                if (dpiEnabled && allowedPackages().isNotEmpty()) "dpi_bypass" else "direct"
            )
            .toString()
    }

    fun allowedPackages(): List<String> {
        val pkgs = mutableListOf<String>()
        if (youtubeEnabled) {
            pkgs.add("com.google.android.youtube")
            pkgs.add("app.revanced.android.youtube")
        }
        if (discordEnabled) {
            pkgs.add("com.discord")
        }
        if (instagramEnabled) {
            pkgs.add("com.instagram.android")
        }
        return pkgs
    }

    fun excludedTelegramPackages(): List<String> {
        return if (telegramExcluded) {
            listOf(
                "org.telegram.messenger",
                "com.radolyn.ayugram",
                "tw.nekomimi.nekogram",
                "com.exteragram.messenger",
                "org.thunderdog.challegram",
            )
        } else {
            emptyList()
        }
    }
}

class SettingsStore(context: Context) {
    private val prefs = context.getSharedPreferences("netrouter_prefs", Context.MODE_PRIVATE)

    private fun generateHexSecret(): String {
        val bytes = ByteArray(16)
        SecureRandom().nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }

    fun load(): RouterSettings {
        var secret = prefs.getString("tg_secret", "") ?: ""
        if (secret.length != 32) {
            secret = generateHexSecret()
            prefs.edit().putString("tg_secret", secret).apply()
        }
        return RouterSettings(
            listenPort = prefs.getInt("listen_port", 10808),
            tgEnabled = prefs.getBoolean("tg_enabled", true),
            tgPort = prefs.getInt("tg_port", 1443),
            tgSecret = secret,
            tgCfEnabled = prefs.getBoolean("tg_cf_enabled", true),
            tgCfMedia = prefs.getBoolean("tg_cf_media", true),
            youtubeEnabled = prefs.getBoolean("youtube_enabled", true),
            discordEnabled = prefs.getBoolean("discord_enabled", true),
            instagramEnabled = prefs.getBoolean("instagram_enabled", true),
            telegramExcluded = prefs.getBoolean("telegram_excluded", true),
            instagramDpiFallback = prefs.getBoolean("instagram_dpi_fallback", false),
            dpiEnabled = prefs.getBoolean("dpi_enabled", true),
            dpiSplitPos = prefs.getInt("dpi_split_pos", 2),
            dpiSplitSni = prefs.getBoolean("dpi_split_sni", true),
            dpiDelayMs = prefs.getInt("dpi_delay_ms", 15),
            blockQuicUdp443 = prefs.getBoolean("block_quic_udp_443", true),
            byedpiPort = prefs.getInt("byedpi_port", 10809),
            byedpiArgs = prefs.getString("byedpi_args", "-d1 -d3:5:3+s -r1+s -a1")
                ?: "-d1 -d3:5:3+s -r1+s -a1",
            upstreamEnabled = prefs.getBoolean("upstream_enabled", false),
            upstreamScheme = prefs.getString("upstream_scheme", "socks5") ?: "socks5",
            upstreamHost = prefs.getString("upstream_host", "") ?: "",
            upstreamPort = prefs.getInt("upstream_port", 1080),
            upstreamUser = prefs.getString("upstream_user", "") ?: "",
            upstreamPass = prefs.getString("upstream_pass", "") ?: "",
            customRulesText = prefs.getString("custom_rules", "") ?: "",
        )
    }

    fun save(s: RouterSettings) {
        prefs.edit()
            .putInt("listen_port", s.listenPort)
            .putBoolean("tg_enabled", s.tgEnabled)
            .putInt("tg_port", s.tgPort)
            .putString("tg_secret", s.tgSecret)
            .putBoolean("tg_cf_enabled", s.tgCfEnabled)
            .putBoolean("tg_cf_media", s.tgCfMedia)
            .putBoolean("youtube_enabled", s.youtubeEnabled)
            .putBoolean("discord_enabled", s.discordEnabled)
            .putBoolean("instagram_enabled", s.instagramEnabled)
            .putBoolean("telegram_excluded", s.telegramExcluded)
            .putBoolean("instagram_dpi_fallback", s.instagramDpiFallback)
            .putBoolean("dpi_enabled", s.dpiEnabled)
            .putInt("dpi_split_pos", s.dpiSplitPos)
            .putBoolean("dpi_split_sni", s.dpiSplitSni)
            .putInt("dpi_delay_ms", s.dpiDelayMs)
            .putBoolean("block_quic_udp_443", s.blockQuicUdp443)
            .putInt("byedpi_port", s.byedpiPort)
            .putString("byedpi_args", s.byedpiArgs)
            .putBoolean("upstream_enabled", s.upstreamEnabled)
            .putString("upstream_scheme", s.upstreamScheme)
            .putString("upstream_host", s.upstreamHost)
            .putInt("upstream_port", s.upstreamPort)
            .putString("upstream_user", s.upstreamUser)
            .putString("upstream_pass", s.upstreamPass)
            .putString("custom_rules", s.customRulesText)
            .apply()
    }
}
