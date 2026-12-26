package com.zaneschepke.wireguardautotunnel.ui.screens.settings.warp

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.zaneschepke.wireguardautotunnel.domain.repository.TunnelRepository
import com.zaneschepke.wireguardautotunnel.feature.warp.WarpCore
import com.zaneschepke.wireguardautotunnel.feature.warp.WarpPrefs
import com.zaneschepke.wireguardautotunnel.feature.warp.WarpState
import com.zaneschepke.wireguardautotunnel.feature.warp.WarpVpnService
import kotlinx.coroutines.delay
import org.koin.compose.koinInject

@Composable
fun WarpScreen(tunnelRepository: TunnelRepository = koinInject()) {
    val context = LocalContext.current
    val tunnels by tunnelRepository.userTunnelsFlow.collectAsState(initial = emptyList())

    var helperId by remember { mutableStateOf(WarpPrefs.helperTunnelId(context)) }
    var transport by remember { mutableStateOf(WarpPrefs.transport(context)) }
    var scan by remember { mutableStateOf(WarpPrefs.scan(context)) }
    var noize by remember { mutableStateOf(WarpPrefs.noize(context)) }
    var sni by remember { mutableStateOf(WarpPrefs.sni(context)) }
    var helperPort by remember { mutableStateOf(WarpPrefs.helperPort(context)) }
    var running by remember { mutableStateOf(WarpState.running) }
    var status by remember { mutableStateOf(WarpState.status) }
    var exitInfo by remember { mutableStateOf(WarpState.exitInfo) }
    var log by remember { mutableStateOf(WarpState.snapshot()) }
    var showLicense by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        while (true) {
            running = WarpState.running
            status = WarpState.status
            exitInfo = WarpState.exitInfo
            log = WarpState.snapshot()
            delay(700)
        }
    }

    fun startService() {
        val intent = Intent(context, WarpVpnService::class.java)
        context.startForegroundService(intent)
    }

    val vpnPermissionLauncher =
        rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
            result ->
            if (result.resultCode == Activity.RESULT_OK) startService()
        }

    // Windscribe tunnels first: they are the intended handshake helper.
    val sortedTunnels =
        remember(tunnels) {
            tunnels.sortedWith(
                compareByDescending<com.zaneschepke.wireguardautotunnel.domain.model.TunnelConfig> {
                    it.name.startsWith("Windscribe")
                }.thenBy { it.name }
            )
        }

    Column(
        modifier =
            Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text("حالت WARP", style = MaterialTheme.typography.titleLarge)
        Text(
            "ترافیک از WARP کلادفلر (MASQUE) عبور می‌کند. دست‌دهی اول از تونل کمکی " +
                "(مثلاً یک لوکیشن Windscribe) انجام می‌شود تا خروجی در کشور همان سرور باشد، " +
                "بعد اتصال مستقیم و با سرعت کامل ادامه پیدا می‌کند و حجم اکانت Windscribe مصرف نمی‌شود.",
            style = MaterialTheme.typography.bodyMedium,
        )

        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("وضعیت: $status", style = MaterialTheme.typography.titleMedium)
                exitInfo?.let { Text(it, style = MaterialTheme.typography.bodyMedium) }
            }
        }

        if (!running) {
            Button(
                onClick = {
                    WarpPrefs.setSni(context, sni)
                    val prepare = VpnService.prepare(context)
                    if (prepare != null) vpnPermissionLauncher.launch(prepare) else startService()
                },
                enabled = helperId >= 0,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("روشن‌کردن WARP")
            }
            if (helperId < 0) {
                Text(
                    "اول از لیست پایین یک تونل کمکی انتخاب کن. اگر تونلی نداری، از «حساب Windscribe» وارد شو تا تونل‌ها ساخته شوند.",
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        } else {
            OutlinedButton(
                onClick = {
                    context.startService(
                        Intent(context, WarpVpnService::class.java)
                            .setAction(WarpVpnService.ACTION_STOP)
                    )
                },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("خاموش‌کردن WARP")
            }
        }

        Text("تونل کمکی (دست‌دهی)", style = MaterialTheme.typography.titleMedium)
        if (sortedTunnels.isEmpty()) {
            Text("هنوز تونلی ساخته نشده است.", style = MaterialTheme.typography.bodyMedium)
        }
        sortedTunnels.forEach { tunnel ->
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier =
                    Modifier.fillMaxWidth()
                        .selectable(selected = helperId == tunnel.id) {
                            helperId = tunnel.id
                            WarpPrefs.setHelperTunnelId(context, tunnel.id)
                        }
                        .padding(vertical = 4.dp),
            ) {
                RadioButton(selected = helperId == tunnel.id, onClick = null)
                Text(tunnel.name, modifier = Modifier.padding(start = 8.dp))
            }
        }

        Text("روش اتصال", style = MaterialTheme.typography.titleMedium)
        WarpCore.Transport.entries.forEach { option ->
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier =
                    Modifier.fillMaxWidth()
                        .selectable(selected = transport == option) {
                            transport = option
                            WarpPrefs.setTransport(context, option)
                        }
                        .padding(vertical = 4.dp),
            ) {
                RadioButton(selected = transport == option, onClick = null)
                Text(option.labelFa, modifier = Modifier.padding(start = 8.dp))
            }
        }
        Text(
            "اگر شبکه‌ات QUIC/UDP را می‌بُرد، حالت خودکار بعد از ناموفق‌بودن HTTP/3 سراغ HTTP/2 می‌رود؛ " +
                "در HTTP/2 کل ترافیک از داخل تونل کمکی رد می‌شود و کندتر است.",
            style = MaterialTheme.typography.bodySmall,
        )

        Text("پروفایل اسکن گیت‌وی", style = MaterialTheme.typography.titleMedium)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            WarpCore.SCAN_PROFILES.forEach { profile ->
                FilterChip(
                    selected = scan == profile,
                    onClick = {
                        scan = profile
                        WarpPrefs.setScan(context, profile)
                    },
                    label = { Text(profile) },
                )
            }
        }

        Text("پروفایل نویز (ضد فیلترینگ)", style = MaterialTheme.typography.titleMedium)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            WarpCore.NOIZE_PROFILES.forEach { profile ->
                FilterChip(
                    selected = noize == profile,
                    onClick = {
                        noize = profile
                        WarpPrefs.setNoize(context, profile)
                    },
                    label = { Text(profile) },
                )
            }
        }

        Text("پورت اندپوینت تونل کمکی", style = MaterialTheme.typography.titleMedium)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            WarpPrefs.HELPER_PORT_OPTIONS.forEach { port ->
                FilterChip(
                    selected = helperPort == port,
                    onClick = {
                        helperPort = port
                        WarpPrefs.setHelperPort(context, port)
                    },
                    label = { Text(if (port == 0) "پیش‌فرض" else port.toString()) },
                )
            }
        }
        Text(
            "اگر دست‌دهی تونل کمکی روی پورت پیش‌فرض (443) نمی‌رسد، پورت‌های دیگر را یکی‌یکی امتحان کن؛ " +
                "فقط پورتی کار می‌کند که سرور واقعاً روی آن گوش بدهد.",
            style = MaterialTheme.typography.bodySmall,
        )

        OutlinedTextField(
            value = sni,
            onValueChange = { sni = it },
            label = { Text("SNI دلخواه (خالی = خودکار)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )

        Text(
            "نکته‌ها: روشن‌کردن WARP تونل فعال فعلی را می‌بندد و kill switch را موقتاً خاموش می‌کند " +
                "(بعد از توقف برمی‌گردد). این حالت فقط روی گوشی‌های arm64 کار می‌کند. " +
                "تونل کمکی باید خودش وصل شود؛ اگر تونل Windscribe دست‌دهی نمی‌کند، WARP هم شروع نمی‌شود.",
            style = MaterialTheme.typography.bodySmall,
        )

        if (log.isNotBlank()) {
            Text("لاگ زنده", style = MaterialTheme.typography.titleMedium)
            Card(modifier = Modifier.fillMaxWidth()) {
                Text(
                    log.takeLast(12_000),
                    fontFamily = FontFamily.Monospace,
                    fontSize = 11.sp,
                    modifier =
                        Modifier.padding(12.dp)
                            .heightIn(max = 420.dp)
                            .verticalScroll(rememberScrollState()),
                )
            }
        }

        OutlinedButton(onClick = { showLicense = !showLicense }, modifier = Modifier.fillMaxWidth()) {
            Text("درباره‌ی هسته‌ی Aether و مجوز AGPL")
        }
        if (showLicense) {
            val licenseText =
                remember {
                    runCatching {
                            context.assets
                                .open("warp/aether-LICENSE-AGPL-3.0.txt")
                                .bufferedReader()
                                .readText()
                        }
                        .getOrElse { "متن مجوز پیدا نشد" }
                }
            Text(
                "حالت WARP از هسته‌ی Aether نسخه‌ی ${WarpCore.VERSION} ساخته‌ی CluvexStudio استفاده می‌کند " +
                    "که تحت مجوز AGPL-3.0 منتشر شده و به‌صورت فرایند جداگانه اجرا می‌شود. " +
                    "کد منبع هسته: ${WarpCore.SOURCE_URL} — نسخه‌ی دقیق: ${WarpCore.RELEASE_URL} " +
                    "متن کامل مجوز و اطلاعیه‌های شخص ثالث داخل برنامه (assets/warp) قرار دارد.",
                style = MaterialTheme.typography.bodySmall,
            )
            Card(modifier = Modifier.fillMaxWidth()) {
                Text(
                    licenseText,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 10.sp,
                    modifier =
                        Modifier.padding(12.dp)
                            .heightIn(max = 420.dp)
                            .verticalScroll(rememberScrollState()),
                )
            }
        }
    }
}
