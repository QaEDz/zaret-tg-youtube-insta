package com.netrouter.android

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.List
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat

class MainActivity : ComponentActivity() {

    private lateinit var store: SettingsStore

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            sendServiceAction(RouterVpnService.ACTION_START)
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* optional */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = SettingsStore(this)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
            ) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }

        setContent {
            MaterialTheme(
                colorScheme = darkColorScheme(
                    primary = Color(0xFF4F8CFF),
                    secondary = Color(0xFF3DDC84),
                    background = Color(0xFF0E1117),
                    surface = Color(0xFF161B22),
                )
            ) {
                NetRouterApp(
                    initialSettings = remember { store.load() },
                    onSaveSettings = { updated ->
                        store.save(updated)
                        if (RouterVpnService.isRunning.value) {
                            sendServiceAction(RouterVpnService.ACTION_RELOAD)
                        }
                    },
                    onToggleVpn = { running ->
                        if (running) {
                            sendServiceAction(RouterVpnService.ACTION_STOP)
                        } else {
                            requestAndStartVpn()
                        }
                    },
                    onOpenTgLink = { link -> openTelegramProxy(link) },
                    onCopyTgLink = { link -> copyToClipboard(link) },
                )
            }
        }
    }

    private fun openTelegramProxy(link: String) {
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(link)))
        } catch (_: Exception) {
            copyToClipboard(link)
            Toast.makeText(this, "Не удалось открыть Telegram — ссылка скопирована", Toast.LENGTH_SHORT).show()
        }
    }

    private fun copyToClipboard(text: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("Telegram Proxy", text))
        Toast.makeText(this, "Ссылка скопирована", Toast.LENGTH_SHORT).show()
    }

    private fun requestAndStartVpn() {
        val intent = VpnService.prepare(this)
        if (intent != null) {
            vpnPermissionLauncher.launch(intent)
        } else {
            sendServiceAction(RouterVpnService.ACTION_START)
        }
    }

    private fun sendServiceAction(action: String) {
        val intent = Intent(this, RouterVpnService::class.java).apply { this.action = action }
        if (action == RouterVpnService.ACTION_START && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
    }
}

@Composable
private fun NetRouterApp(
    initialSettings: RouterSettings,
    onSaveSettings: (RouterSettings) -> Unit,
    onToggleVpn: (Boolean) -> Unit,
    onOpenTgLink: (String) -> Unit,
    onCopyTgLink: (String) -> Unit,
) {
    var tab by remember { mutableIntStateOf(0) }
    var settings by remember { mutableStateOf(initialSettings) }
    val isRunning by RouterVpnService.isRunning.collectAsState()
    val tgRunning by RouterVpnService.tgRunning.collectAsState()
    val tgLinkState by RouterVpnService.tgLink.collectAsState()
    val tunnelRunning by RouterVpnService.tunnelRunning.collectAsState()
    val byedpiRunning by RouterVpnService.byedpiRunning.collectAsState()
    val status by RouterVpnService.statusMessage.collectAsState()
    val stats by RouterVpnService.stats.collectAsState()
    val logs by RouterVpnService.logs.collectAsState()

    val effectiveTgLink = tgLinkState.ifBlank { settings.tgProxyLink() }

    fun update(transform: (RouterSettings) -> RouterSettings) {
        val next = transform(settings)
        settings = next
        onSaveSettings(next)
    }

    Scaffold(
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = tab == 0,
                    onClick = { tab = 0 },
                    icon = { Icon(Icons.Default.Home, contentDescription = null) },
                    label = { Text("Главная") }
                )
                NavigationBarItem(
                    selected = tab == 1,
                    onClick = { tab = 1 },
                    icon = { Icon(Icons.Default.Settings, contentDescription = null) },
                    label = { Text("Прокси") }
                )
                NavigationBarItem(
                    selected = tab == 2,
                    onClick = { tab = 2 },
                    icon = { Icon(Icons.Default.Apps, contentDescription = null) },
                    label = { Text("Сервисы") }
                )
                NavigationBarItem(
                    selected = tab == 3,
                    onClick = { tab = 3 },
                    icon = { Icon(Icons.Default.List, contentDescription = null) },
                    label = { Text("Логи") }
                )
            }
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(16.dp)
        ) {
            when (tab) {
                0 -> DashboardTab(
                    isRunning = isRunning,
                    tgRunning = tgRunning,
                    tunnelRunning = tunnelRunning,
                    byedpiRunning = byedpiRunning,
                    tgLink = effectiveTgLink,
                    status = status,
                    stats = stats,
                    settings = settings,
                    onToggleVpn = { onToggleVpn(isRunning) },
                    onOpenTgLink = { onOpenTgLink(effectiveTgLink) },
                    onCopyTgLink = { onCopyTgLink(effectiveTgLink) },
                )
                1 -> ProxyAndDpiTab(
                    settings = settings,
                    onUpdate = ::update
                )
                2 -> ServicesTab(
                    settings = settings,
                    onUpdate = ::update
                )
                3 -> LogsTab(logs = logs)
            }
        }
    }
}

@Composable
private fun DashboardTab(
    isRunning: Boolean,
    tgRunning: Boolean,
    tunnelRunning: Boolean,
    byedpiRunning: Boolean,
    tgLink: String,
    status: String,
    stats: RouterStats,
    settings: RouterSettings,
    onToggleVpn: () -> Unit,
    onOpenTgLink: () -> Unit,
    onCopyTgLink: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("zaret-tg-youtube-insta", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        Text(
            "Telegram (MTProto WS) + YouTube / Discord (DPI Bypass) + Instagram (Upstream)",
            style = MaterialTheme.typography.bodySmall,
            color = Color.Gray
        )

        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    if (isRunning) "● РАБОТАЕТ" else "○ ОСТАНОВЛЕН",
                    color = if (isRunning) Color(0xFF3DDC84) else Color.Gray,
                    fontWeight = FontWeight.Bold
                )
                Text(status, style = MaterialTheme.typography.bodyMedium)
                Text(
                    "TUN-мост (hev-socks5-tunnel): ${if (tunnelRunning) "активен" else "остановлен"}",
                    style = MaterialTheme.typography.bodySmall,
                    color = if (tunnelRunning) Color(0xFF3DDC84) else Color.Gray
                )
                Text(
                    "ByeDPI (127.0.0.1:${settings.byedpiPort}): ${if (byedpiRunning) "активен" else "остановлен"}",
                    style = MaterialTheme.typography.bodySmall,
                    color = if (byedpiRunning) Color(0xFF3DDC84) else Color.Gray
                )
                Spacer(Modifier.height(4.dp))
                Button(
                    onClick = onToggleVpn,
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (isRunning) Color(0xFFE5534B) else MaterialTheme.colorScheme.primary
                    )
                ) {
                    Text(if (isRunning) "Остановить всё" else "Запустить всё")
                }
            }
        }

        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Telegram MTProto Proxy", fontWeight = FontWeight.SemiBold)
                    Text(
                        if (tgRunning) "● Активен" else "○ Выкл",
                        color = if (tgRunning) Color(0xFF3DDC84) else Color.Gray,
                        fontSize = 12.sp
                    )
                }
                Text(
                    "127.0.0.1:${settings.tgPort}  •  ${settings.tgSecretWithPrefix().take(12)}…",
                    fontFamily = FontFamily.Monospace,
                    fontSize = 12.sp,
                    color = Color(0xFFD0D7DE)
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = onOpenTgLink,
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Подключить в TG")
                    }
                    OutlinedButton(
                        onClick = onCopyTgLink,
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Скопировать")
                    }
                }
                Text(
                    tgLink,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.sp,
                    color = Color.Gray
                )
            }
        }

        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Статистика TUN-роутера", fontWeight = FontWeight.SemiBold)
                StatRow("Активные", stats.connectionsActive.toString())
                StatRow("Всего", stats.connectionsTotal.toString())
                StatRow("DPI Bypass (YouTube/Discord)", stats.routedDpiBypass.toString())
                StatRow("Upstream Proxy (Instagram)", stats.routedUpstream.toString())
                StatRow("Напрямую", stats.routedDirect.toString())
                StatRow("Заблокировано", stats.routedBlocked.toString())
                StatRow("Ошибки", stats.connectionsFailed.toString())
                StatRow("Трафик ↑ / ↓", "${formatBytes(stats.bytesUp)} / ${formatBytes(stats.bytesDown)}")
            }
        }
    }
}

@Composable
private fun ProxyAndDpiTab(
    settings: RouterSettings,
    onUpdate: ((RouterSettings) -> RouterSettings) -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("Upstream-прокси (Instagram)", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        ToggleRow("Включить upstream-прокси", settings.upstreamEnabled) { v ->
            onUpdate { it.copy(upstreamEnabled = v) }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(
                selected = settings.upstreamScheme == "socks5",
                onClick = { onUpdate { it.copy(upstreamScheme = "socks5") } },
                label = { Text("SOCKS5") }
            )
            FilterChip(
                selected = settings.upstreamScheme == "http",
                onClick = { onUpdate { it.copy(upstreamScheme = "http") } },
                label = { Text("HTTP CONNECT") }
            )
        }
        OutlinedTextField(
            value = settings.upstreamHost,
            onValueChange = { v -> onUpdate { it.copy(upstreamHost = v) } },
            label = { Text("Хост / IP прокси") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true
        )
        OutlinedTextField(
            value = settings.upstreamPort.toString(),
            onValueChange = { v ->
                val p = v.filter(Char::isDigit).toIntOrNull() ?: 1080
                onUpdate { it.copy(upstreamPort = p.coerceIn(1, 65535)) }
            },
            label = { Text("Порт") },
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
            modifier = Modifier.fillMaxWidth(),
            singleLine = true
        )
        OutlinedTextField(
            value = settings.upstreamUser,
            onValueChange = { v -> onUpdate { it.copy(upstreamUser = v) } },
            label = { Text("Логин (необязательно)") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true
        )
        OutlinedTextField(
            value = settings.upstreamPass,
            onValueChange = { v -> onUpdate { it.copy(upstreamPass = v) } },
            label = { Text("Пароль (необязательно)") },
            visualTransformation = PasswordVisualTransformation(),
            modifier = Modifier.fillMaxWidth(),
            singleLine = true
        )

        Spacer(Modifier.height(8.dp))
        Text("ByeDPI (YouTube / Discord)", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        ToggleRow("Включить ByeDPI", settings.dpiEnabled) { v ->
            onUpdate { it.copy(dpiEnabled = v) }
        }
        ToggleRow("Блокировать QUIC (UDP 443)", settings.blockQuicUdp443) { v ->
            onUpdate { it.copy(blockQuicUdp443 = v) }
        }
        OutlinedTextField(
            value = settings.byedpiArgs,
            onValueChange = { v -> onUpdate { it.copy(byedpiArgs = v) } },
            label = { Text("Стратегия ByeDPI (аргументы)") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true
        )
        Text("Быстрые пресеты ByeDPI:", style = MaterialTheme.typography.bodySmall, color = Color.Gray)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            val p1 = "-d1 -d3:5:3+s -r1+s -a1"
            val p2 = "-o1 -r1+s -s1+s -d3+s -a1"
            FilterChip(
                selected = settings.byedpiArgs.trim() == p1,
                onClick = { onUpdate { it.copy(byedpiArgs = p1) } },
                label = { Text("Disorder+TLS") }
            )
            FilterChip(
                selected = settings.byedpiArgs.trim() == p2,
                onClick = { onUpdate { it.copy(byedpiArgs = p2) } },
                label = { Text("OOB+Split") }
            )
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            val p3 = "-o1 -a1 -At,r,s,c -f-1 -r1+s -a1"
            val p4 = "-d1 -s1+s -d3+s -s6+s -s9+s -s12+s -a1"
            FilterChip(
                selected = settings.byedpiArgs.trim() == p3,
                onClick = { onUpdate { it.copy(byedpiArgs = p3) } },
                label = { Text("Auto+Fake") }
            )
            FilterChip(
                selected = settings.byedpiArgs.trim() == p4,
                onClick = { onUpdate { it.copy(byedpiArgs = p4) } },
                label = { Text("Multisplit") }
            )
        }

        OutlinedTextField(
            value = settings.customRulesText,
            onValueChange = { v -> onUpdate { it.copy(customRulesText = v) } },
            label = { Text("Свои правила (домен=dpi|upstream|direct|block)") },
            modifier = Modifier
                .fillMaxWidth()
                .height(120.dp)
        )
    }
}

@Composable
private fun ServicesTab(
    settings: RouterSettings,
    onUpdate: ((RouterSettings) -> RouterSettings) -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("Сервисы", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        ToggleRow("Telegram MTProto WS Proxy (порт ${settings.tgPort})", settings.tgEnabled) { v ->
            onUpdate { it.copy(tgEnabled = v) }
        }
        ToggleRow("Telegram: Cloudflare CDN", settings.tgCfEnabled) { v ->
            onUpdate { it.copy(tgCfEnabled = v) }
        }
        ToggleRow("Telegram: Cloudflare для медиа", settings.tgCfMedia) { v ->
            onUpdate { it.copy(tgCfMedia = v) }
        }
        Spacer(Modifier.height(6.dp))
        Text("VPN Split Tunneling", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
        ToggleRow("YouTube (DPI Bypass)", settings.youtubeEnabled) { v ->
            onUpdate { it.copy(youtubeEnabled = v) }
        }
        ToggleRow("Discord (DPI Bypass)", settings.discordEnabled) { v ->
            onUpdate { it.copy(discordEnabled = v) }
        }
        ToggleRow("Instagram (Upstream Proxy)", settings.instagramEnabled) { v ->
            onUpdate { it.copy(instagramEnabled = v) }
        }
        ToggleRow("Instagram: DPI fallback без прокси", settings.instagramDpiFallback) { v ->
            onUpdate { it.copy(instagramDpiFallback = v) }
        }
        ToggleRow("Исключить Telegram из VPN", settings.telegramExcluded) { v ->
            onUpdate { it.copy(telegramExcluded = v) }
        }
    }
}

@Composable
private fun LogsTab(logs: List<String>) {
    Column(modifier = Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Журнал Rust-движка", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        if (logs.isEmpty()) {
            Text("Логов пока нет. Запустите сервисы.", color = Color.Gray)
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                items(logs.asReversed()) { line ->
                    Text(
                        line,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        color = Color(0xFFD0D7DE)
                    )
                }
            }
        }
    }
}

@Composable
private fun ToggleRow(label: String, checked: Boolean, onCheckedChange: (Boolean) -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(label, modifier = Modifier.weight(1f))
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}

@Composable
private fun StatRow(label: String, value: String) {
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(label, color = Color.Gray)
        Text(value, fontWeight = FontWeight.Medium)
    }
}

private fun formatBytes(bytes: Long): String {
    if (bytes < 1024) return "$bytes Б"
    val kb = bytes / 1024.0
    if (kb < 1024) return String.format("%.1f КиБ", kb)
    val mb = kb / 1024.0
    return String.format("%.2f МиБ", mb)
}
