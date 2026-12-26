package com.zaneschepke.wireguardautotunnel.feature.warp

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import com.wgtunnel.backend.model.BackendMode
import com.wgtunnel.backend.model.ProxyConfig
import com.wgtunnel.hevtunnel.TProxyService
import com.wgtunnel.parser.AmneziaConfigNormalizer
import com.zaneschepke.wireguardautotunnel.MainActivity
import com.zaneschepke.wireguardautotunnel.R
import com.zaneschepke.wireguardautotunnel.core.tunnel.TunnelProvider
import com.zaneschepke.wireguardautotunnel.domain.model.LockdownSettings
import com.zaneschepke.wireguardautotunnel.domain.repository.GeneralSettingRepository
import com.zaneschepke.wireguardautotunnel.domain.repository.LockdownSettingsRepository
import com.zaneschepke.wireguardautotunnel.domain.repository.MonitoringSettingsRepository
import com.zaneschepke.wireguardautotunnel.domain.repository.TunnelRepository
import java.io.File
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.koin.core.component.KoinComponent
import org.koin.core.component.inject

/**
 * System-VPN front end for WARP mode.
 *
 * 1. The chosen helper tunnel is started in userspace proxy mode (netstack, no
 *    VpnService), exposing SOCKS5 with UDP ASSOCIATE on 127.0.0.1:[WarpCore.HELPER_PORT].
 *    We verify real egress through it (a SOCKS5 CONNECT to 1.1.1.1:443) before trusting
 *    it — a listening proxy alone does not prove the WireGuard handshake happened.
 * 2. The Aether core process is started (HTTP/3 + --handshake-via, or the HTTP/2
 *    upstream fallback) and serves SOCKS5 on 127.0.0.1:[WarpCore.SOCKS_PORT].
 * 3. A VpnService TUN captures device traffic; hev-socks5-tunnel bridges TUN -> core
 *    SOCKS5. This app's own uid is excluded from the TUN so the core and the helper
 *    reach the internet directly instead of looping into themselves.
 *
 * Interplay: starting WARP stops any active tunnel and turns the kill switch off (its
 * TUN would be revoked by ours); if the kill switch was on, it is restored on stop.
 * The helper config itself is never written to disk by this service — it stays in the
 * app database and is handed to the backend in memory. The core's own WARP identity
 * (aether.toml) lives in the app-private files dir.
 */
class WarpVpnService : VpnService(), KoinComponent {

    private val tunnelRepository: TunnelRepository by inject()
    private val generalSettingRepository: GeneralSettingRepository by inject()
    private val monitoringSettingsRepository: MonitoringSettingsRepository by inject()
    private val lockdownSettingsRepository: LockdownSettingsRepository by inject()
    private val tunnelProvider: TunnelProvider by inject()

    @Volatile private var stopping = false
    @Volatile private var coreProcess: Process? = null
    private var tunFd: ParcelFileDescriptor? = null
    private var worker: Thread? = null
    @Volatile private var helperTunnelId: Int? = null
    @Volatile private var killSwitchToRestore: LockdownSettings? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopAll("خاموش شد")
            stopSelf()
            return START_NOT_STICKY
        }
        if (WarpState.running) return START_STICKY
        stopping = false
        WarpState.running = true
        WarpState.connected = false
        WarpState.exitInfo = null
        WarpState.status = "در حال شروع حالت WARP…"
        WarpState.clearLog()
        startForegroundNotification()
        worker = thread(name = "wgf-warp") { runWarp() }
        return START_STICKY
    }

    private fun runWarp() {
        try {
            if (!Build.SUPPORTED_64_BIT_ABIS.contains("arm64-v8a")) {
                throw IllegalStateException(
                    "هسته‌ی WARP فقط برای گوشی‌های arm64 است (این دستگاه: " +
                        Build.SUPPORTED_ABIS.joinToString() + ")"
                )
            }
            val binary = File(applicationInfo.nativeLibraryDir, WarpCore.BINARY_NAME)
            if (!binary.exists()) {
                throw IllegalStateException("فایل هسته‌ی WARP پیدا نشد: ${binary.absolutePath}")
            }

            val tunnelId = WarpPrefs.helperTunnelId(this)
            if (tunnelId < 0) {
                throw IllegalStateException("اول یک تونل کمکی (مثلاً یک لوکیشن Windscribe) انتخاب کن")
            }
            val tunnelConfig =
                runBlocking { tunnelRepository.getById(tunnelId) }
                    ?: throw IllegalStateException("تونل کمکی انتخاب‌شده دیگر وجود ندارد")

            val generalSettings = runBlocking { generalSettingRepository.getGeneralSettings() }
            val monitoringSettings =
                runBlocking { monitoringSettingsRepository.getMonitoringSettings() }
            val lockdownSettings =
                runBlocking { lockdownSettingsRepository.getLockdownSettings() }
            // Optional endpoint-port override for the helper: where UDP/443 is
            // DPI-dropped, another port the server listens on may pass. Only
            // the in-memory copy changes; the saved tunnel is untouched.
            val helperPort = WarpPrefs.helperPort(this)
            val effectiveConfig =
                if (helperPort in 1..65535) {
                    val rewritten =
                        tunnelConfig.quickConfig.replace(
                            Regex("""(?im)^(Endpoint\s*=\s*\S+?):\d+\s*$"""),
                            "$1:$helperPort",
                        )
                    WarpState.log("پورت اندپوینت تونل کمکی برای این اجرا: $helperPort")
                    tunnelConfig.copy(quickConfig = rewritten)
                } else {
                    tunnelConfig
                }
            val runConfig = AmneziaConfigNormalizer.ensureAmneziaCompatibility(
                effectiveConfig.getConfig()
            )

            WarpState.status = "در حال روشن‌کردن تونل کمکی…"
            WarpState.log("تونل کمکی: ${tunnelConfig.name}")

            // Free the VPN slot / proxy ports, and switch the kill switch off for the
            // duration of WARP (restored in stopAll if it was on).
            runBlocking { tunnelProvider.stopActiveTunnels() }
            if (lockdownSettings.enabled) {
                killSwitchToRestore = lockdownSettings
                runCatching { runBlocking { tunnelProvider.disableKillSwitch() } }
                WarpState.log("کلید قطع اضطراری (kill switch) موقتاً خاموش شد؛ بعد از توقف WARP برمی‌گردد")
            }

            val proxyConfig =
                ProxyConfig(
                    socks5 =
                        ProxyConfig.Socks5(
                            host = WarpCore.HELPER_HOST,
                            port = WarpCore.HELPER_PORT,
                        ),
                    http = null,
                )
            val helperTunnel =
                tunnelConfig.toBackendTunnel(
                    monitoringSettings = monitoringSettings,
                    scriptsEnabled = generalSettings.tunnelScriptingEnabled,
                    generalSettings = generalSettings,
                    entry = null,
                )
            val startResult =
                runBlocking {
                    tunnelProvider.startTunnel(
                        tunnel = helperTunnel,
                        mode = BackendMode.Proxy(config = runConfig, proxyConfig = proxyConfig),
                        tunnelDnsConfig = null,
                        outerConfig = null,
                    )
                }
            if (startResult.isFailure) {
                throw IllegalStateException(
                    "تونل کمکی روشن نشد: ${startResult.exceptionOrNull()?.message}"
                )
            }
            helperTunnelId = tunnelId
            if (stopping) return

            WarpState.status = "در انتظار دست‌دهی تونل کمکی…"
            waitForHelperEgress(timeoutMs = 90_000)
            if (stopping) return
            WarpState.log("تونل کمکی وصل است و ترافیک از آن عبور می‌کند")

            val transport = WarpPrefs.transport(this)
            val attempts = WarpCore.attemptsFor(transport)
            var lastError: Exception? = null
            for ((index, attempt) in attempts.withIndex()) {
                if (stopping) return
                try {
                    WarpState.status =
                        if (attempt == WarpCore.Transport.H3) {
                            "در حال اتصال WARP با HTTP/3 (دست‌دهی از تونل کمکی)…"
                        } else {
                            "در حال اتصال WARP با HTTP/2 از داخل تونل کمکی…"
                        }
                    startCore(binary, attempt)
                    lastError = null
                    break
                } catch (e: Exception) {
                    lastError = e
                    WarpState.log("تلاش ${attempt.key} ناموفق بود: ${e.message}")
                    killCore()
                    if (index < attempts.lastIndex) {
                        WarpState.log("رفتن سراغ روش بعدی…")
                    }
                }
            }
            if (lastError != null) throw lastError
            if (stopping) return

            checkExitThroughWarp()
            startTunBridge()
            if (stopping) return

            WarpState.connected = true
            WarpState.status = "متصل — حالت WARP فعال است"
            WarpState.log("تونل VPN بالا آمد؛ ترافیک دستگاه از WARP عبور می‌کند")

            val exit = coreProcess?.waitFor() ?: -1
            if (!stopping) {
                WarpState.log("هسته‌ی WARP با کد $exit بسته شد")
                stopAll("هسته بسته شد (کد $exit) — لاگ را ببین")
                stopSelf()
            }
        } catch (e: Exception) {
            if (!stopping) {
                WarpState.log("خطا: ${e.message}")
                stopAll("خطا: ${e.message}")
                stopSelf()
            }
        }
    }

    private fun startCore(binary: File, attempt: WarpCore.Transport) {
        val configFile = File(filesDir, "aether.toml")
        val args =
            WarpCore.buildArgs(
                binaryPath = binary.absolutePath,
                configPath = configFile.absolutePath,
                transport = attempt,
                scan = WarpPrefs.scan(this),
                noize = WarpPrefs.noize(this),
                sni = WarpPrefs.sni(this),
            )
        WarpState.log("$ " + args.joinToString(" "))
        val pb = ProcessBuilder(args).directory(filesDir).redirectErrorStream(true)
        pb.environment()["HOME"] = filesDir.absolutePath
        pb.environment()["TMPDIR"] = cacheDir.absolutePath
        pb.environment()["AETHER_NATIVE_LIB_DIR"] = applicationInfo.nativeLibraryDir
        val process = pb.start()
        coreProcess = process
        thread(name = "wgf-warp-core-log") {
            try {
                process.inputStream.bufferedReader().forEachLine { WarpState.log(it) }
            } catch (_: Exception) {
                // process ended; the waiter in runWarp reports the exit
            }
        }
        waitForCoreSocks(process, timeoutMs = 240_000)
    }

    private fun startTunBridge() {
        WarpState.status = "در حال ساخت تونل VPN…"
        val builder =
            Builder()
                .setSession("WGF Tunnel WARP")
                .setMtu(1400)
                .addAddress("172.19.0.1", 30)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("1.1.1.1")
                .addDnsServer("8.8.8.8")
        try {
            builder.addDisallowedApplication(packageName)
        } catch (e: Exception) {
            WarpState.log("حذف خود برنامه از تونل ناموفق بود: ${e.message}")
        }
        val tun =
            builder.establish()
                ?: throw IllegalStateException(
                    "ساخت VPN ممکن نشد؛ اجازه‌ی VPN را به برنامه بده و دوباره تلاش کن"
                )
        tunFd = tun

        val hevConfig = File(cacheDir, "wgf-warp-hev.yml")
        hevConfig.writeText(
            """
            tunnel:
              name: tun0
              mtu: 1400
              ipv4: 172.19.0.1
              icmp: 'reply'
            socks5:
              port: ${WarpCore.SOCKS_PORT}
              address: ${WarpCore.SOCKS_HOST}
              udp: 'udp'
              pipeline: true
            misc:
              log-file: stderr
              log-level: warn
            """
                .trimIndent() + "\n"
        )
        val fd = tun.detachFd()
        tunFd = null
        var started = false
        for (attempt in 0 until 10) {
            if (TProxyService.TProxyStartService(hevConfig.absolutePath, fd)) {
                started = true
                break
            }
            Thread.sleep(300)
        }
        if (!started) throw IllegalStateException("پل TUN به SOCKS (hev) شروع نشد")
    }

    /** SOCKS5 CONNECT through the helper to 1.1.1.1:443; proves WG egress, not just a listener. */
    private fun waitForHelperEgress(timeoutMs: Long) {
        val deadline = System.currentTimeMillis() + timeoutMs
        var lastError = "timeout"
        while (System.currentTimeMillis() < deadline) {
            if (stopping) return
            try {
                socks5Connect(WarpCore.HELPER_HOST, WarpCore.HELPER_PORT, "1.1.1.1", 443, 5_000)
                    .use { return }
            } catch (e: Exception) {
                lastError = e.message ?: e.javaClass.simpleName
                Thread.sleep(1_000)
            }
        }
        throw IllegalStateException(
            "تونل کمکی دست‌دهی نکرد (۹۰ ثانیه). اول خود تونل را جدا تست کن؛ " +
                "اگر وصل نمی‌شود مشکل از کانفیگ/سرور کمکی است. آخرین خطا: $lastError"
        )
    }

    private fun waitForCoreSocks(process: Process, timeoutMs: Long) {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (stopping) return
            if (!process.isAlive) {
                throw IllegalStateException(
                    "هسته‌ی WARP زود بسته شد (کد ${process.exitValue()}). لاگ بالا را ببین"
                )
            }
            try {
                Socket().use {
                    it.connect(InetSocketAddress(WarpCore.SOCKS_HOST, WarpCore.SOCKS_PORT), 500)
                }
                WarpState.log("پروکسی SOCKS5 هسته روی ${WarpCore.SOCKS_HOST}:${WarpCore.SOCKS_PORT} آماده است")
                return
            } catch (_: IOException) {
                Thread.sleep(500)
            }
        }
        throw IllegalStateException(
            "اتصال WARP در ۴ دقیقه کامل نشد. پروفایل اسکن/نویز دیگری را امتحان کن"
        )
    }

    /** Best-effort: ask Cloudflare trace through the core SOCKS5 which country we exit in. */
    private fun checkExitThroughWarp() {
        try {
            val socket =
                socks5Connect(
                    WarpCore.SOCKS_HOST,
                    WarpCore.SOCKS_PORT,
                    "www.cloudflare.com",
                    80,
                    10_000,
                )
            socket.use {
                it.soTimeout = 10_000
                val req =
                    "GET /cdn-cgi/trace HTTP/1.0\r\nHost: www.cloudflare.com\r\n\r\n"
                it.getOutputStream().write(req.toByteArray(Charsets.US_ASCII))
                val body = it.getInputStream().readBytes().decodeToString()
                val loc = Regex("(?m)^loc=(\\S+)").find(body)?.groupValues?.get(1)
                val warp = Regex("(?m)^warp=(\\S+)").find(body)?.groupValues?.get(1)
                if (loc != null) {
                    WarpState.exitInfo = "خروجی WARP: کشور $loc" + (warp?.let { w -> " (warp=$w)" } ?: "")
                    WarpState.log(WarpState.exitInfo!!)
                }
            }
        } catch (e: Exception) {
            WarpState.log("بررسی کشور خروجی ممکن نشد (مهم نیست): ${e.message}")
        }
    }

    private fun socks5Connect(
        proxyHost: String,
        proxyPort: Int,
        destHost: String,
        destPort: Int,
        timeoutMs: Int,
    ): Socket {
        val socket = Socket()
        socket.connect(InetSocketAddress(proxyHost, proxyPort), timeoutMs)
        socket.soTimeout = timeoutMs
        val out = socket.getOutputStream()
        val inp = socket.getInputStream()
        // greeting: version 5, one method, no-auth
        out.write(byteArrayOf(5, 1, 0))
        out.flush()
        val greeting = ByteArray(2)
        readFully(inp, greeting)
        check(greeting[0].toInt() == 5 && greeting[1].toInt() == 0) { "SOCKS5 greeting rejected" }
        val hostBytes = destHost.toByteArray(Charsets.US_ASCII)
        val isIpv4 = destHost.matches(Regex("\\d+\\.\\d+\\.\\d+\\.\\d+"))
        val request =
            if (isIpv4) {
                byteArrayOf(5, 1, 0, 1) +
                    destHost.split(".").map { it.toInt().toByte() }.toByteArray() +
                    byteArrayOf((destPort shr 8).toByte(), destPort.toByte())
            } else {
                byteArrayOf(5, 1, 0, 3, hostBytes.size.toByte()) +
                    hostBytes +
                    byteArrayOf((destPort shr 8).toByte(), destPort.toByte())
            }
        out.write(request)
        out.flush()
        val head = ByteArray(4)
        readFully(inp, head)
        check(head[0].toInt() == 5 && head[1].toInt() == 0) {
            "SOCKS5 CONNECT failed (code ${head[1].toInt()})"
        }
        val addrLen =
            when (head[3].toInt()) {
                1 -> 4
                3 -> inp.read()
                4 -> 16
                else -> throw IOException("SOCKS5 bad address type ${head[3]}")
            }
        readFully(inp, ByteArray(addrLen + 2))
        return socket
    }

    private fun readFully(inp: java.io.InputStream, buffer: ByteArray) {
        var offset = 0
        while (offset < buffer.size) {
            val read = inp.read(buffer, offset, buffer.size - offset)
            if (read < 0) throw IOException("SOCKS5 connection closed early")
            offset += read
        }
    }

    private fun killCore() {
        coreProcess?.let { p ->
            try {
                p.destroy()
                if (!p.waitFor(3, TimeUnit.SECONDS)) p.destroyForcibly()
            } catch (_: Exception) {
            }
        }
        coreProcess = null
    }

    @Synchronized
    private fun stopAll(status: String) {
        stopping = true
        try {
            TProxyService.TProxyStopService()
        } catch (_: Exception) {
        }
        try {
            tunFd?.close()
        } catch (_: Exception) {
        }
        tunFd = null
        killCore()
        val id = helperTunnelId
        helperTunnelId = null
        if (id != null) {
            try {
                runBlocking(Dispatchers.IO) { tunnelProvider.stopTunnel(id) }
                WarpState.log("تونل کمکی خاموش شد")
            } catch (e: Exception) {
                WarpState.log("خاموش‌کردن تونل کمکی ناموفق بود: ${e.message}")
            }
        }
        val restore = killSwitchToRestore
        killSwitchToRestore = null
        if (restore != null) {
            try {
                runBlocking(Dispatchers.IO) { tunnelProvider.applyKillSwitch(restore) }
                WarpState.log("کلید قطع اضطراری (kill switch) به حالت قبل برگشت")
            } catch (e: Exception) {
                WarpState.log("برگرداندن kill switch ناموفق بود: ${e.message}")
            }
        }
        WarpState.running = false
        WarpState.connected = false
        WarpState.status = status
        try {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } catch (_: Exception) {
        }
    }

    override fun onRevoke() {
        stopAll("اجازه‌ی VPN پس گرفته شد")
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopAll("خاموش شد")
        super.onDestroy()
    }

    private fun startForegroundNotification() {
        val channelId = CHANNEL_ID
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(channelId, "WARP", NotificationManager.IMPORTANCE_LOW)
        )
        val pi =
            PendingIntent.getActivity(
                this,
                0,
                Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
        val notification: Notification =
            Notification.Builder(this, channelId)
                .setContentTitle("حالت WARP")
                .setContentText("WARP روی MASQUE با تونل کمکی WireGuard/AmneziaWG")
                .setSmallIcon(R.drawable.qs_logo)
                .setContentIntent(pi)
                .setOngoing(true)
                .build()
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    companion object {
        const val ACTION_STOP = "com.farhad.wgftunnel.warp.STOP"
        private const val CHANNEL_ID = "wgf_warp"
        private const val NOTIFICATION_ID = 4819
    }
}
