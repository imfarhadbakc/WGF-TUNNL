package com.zaneschepke.wireguardautotunnel.feature.warp

import android.content.Context
import android.content.SharedPreferences

/**
 * WARP mode (WGF Tunnel): Cloudflare WARP over MASQUE, powered by the Aether core
 * (CluvexStudio/Aether v2.5.0, AGPL-3.0) running as a separate process.
 *
 * A saved WireGuard/AmneziaWG tunnel (ideally a Windscribe location) is started in the
 * app's userspace proxy mode and used as the handshake helper: with HTTP/3 the core's
 * `--handshake-via` makes the first QUIC handshake leave through that tunnel, so WARP
 * assigns an exit in the helper's country, then the connection migrates to the direct
 * line at full speed. If QUIC is DPI-killed, the HTTP/2 fallback dials through the
 * helper as a plain upstream proxy instead (slower, still a foreign exit).
 */
object WarpCore {
    const val VERSION = "2.5.0"
    const val SOURCE_URL = "https://github.com/CluvexStudio/Aether"
    const val RELEASE_URL = "https://github.com/CluvexStudio/Aether/releases/tag/v2.5.0"
    const val BINARY_NAME = "libaether.so"
    const val SOCKS_HOST = "127.0.0.1"
    const val SOCKS_PORT = 1819
    const val HELPER_HOST = "127.0.0.1"
    const val HELPER_PORT = 25350

    enum class Transport(val key: String, val labelFa: String) {
        AUTO("auto", "خودکار (اول HTTP/3، بعد HTTP/2)"),
        H3("h3", "فقط HTTP/3 (سریع، خروجی کشور سرور کمکی)"),
        H2("h2", "فقط HTTP/2 (از داخل تونل کمکی، کندتر)"),
    }

    val SCAN_PROFILES = listOf("balanced", "turbo", "thorough", "verified", "ironclad")
    val NOIZE_PROFILES = listOf("balanced", "firewall", "gfw", "aggressive", "light", "off")

    /** Command line for one core attempt. Pure function so it can be unit tested. */
    fun buildArgs(
        binaryPath: String,
        configPath: String,
        transport: Transport,
        scan: String,
        noize: String,
        sni: String,
    ): List<String> {
        require(transport != Transport.AUTO) { "AUTO must be resolved to a concrete attempt" }
        val args =
            mutableListOf(
                binaryPath,
                "--masque",
                "--bind",
                "$SOCKS_HOST:$SOCKS_PORT",
                "--config",
                configPath,
                "--scan",
                scan.ifBlank { "balanced" },
                "--noize",
                noize.ifBlank { "balanced" },
                "--quick-reconnect",
            )
        when (transport) {
            Transport.H3 -> {
                args += listOf("--h3", "--handshake-via", "socks5://$HELPER_HOST:$HELPER_PORT")
            }
            Transport.H2 -> {
                // --handshake-via does not combine with --h2 in the core; dial the whole
                // MASQUE/TCP connection through the helper instead, and fragment the
                // ClientHello (helps where the SNI is reset, as in Iran).
                args +=
                    listOf(
                        "--h2",
                        "--upstream",
                        "socks5://$HELPER_HOST:$HELPER_PORT",
                        "--fragment",
                    )
            }
            Transport.AUTO -> error("unreachable")
        }
        val cleanSni = sni.trim()
        if (cleanSni.isNotEmpty()) {
            args += listOf("--masque-sni", cleanSni)
        }
        return args
    }

    /** Attempts to run for a chosen transport, in order. */
    fun attemptsFor(transport: Transport): List<Transport> =
        when (transport) {
            Transport.AUTO -> listOf(Transport.H3, Transport.H2)
            else -> listOf(transport)
        }
}

/** Live status/log shared between [WarpVpnService] and the WARP screen. */
object WarpState {
    @Volatile var running: Boolean = false
    @Volatile var connected: Boolean = false
    @Volatile var status: String = "خاموش"
    @Volatile var exitInfo: String? = null

    private val logBuffer = StringBuilder()
    private const val MAX_LOG_CHARS = 120_000
    private const val TRIM_TO_CHARS = 80_000

    @Synchronized
    fun log(line: String) {
        // Never let a helper private key or session material reach the log, even if a
        // future core version prints its config.
        val safe =
            line.replace(Regex("(?i)(privatekey|presharedkey|password)\\s*[=:]\\s*\\S+"), "$1=***")
        logBuffer.append(safe).append('\n')
        if (logBuffer.length > MAX_LOG_CHARS) {
            logBuffer.delete(0, logBuffer.length - TRIM_TO_CHARS)
        }
    }

    @Synchronized fun clearLog() = logBuffer.setLength(0)

    @Synchronized fun snapshot(): String = logBuffer.toString()
}

object WarpPrefs {
    private const val PREFS = "wgf_warp_settings"
    private const val KEY_HELPER_ID = "helper_tunnel_id"
    private const val KEY_TRANSPORT = "transport"
    private const val KEY_SCAN = "scan"
    private const val KEY_NOIZE = "noize"
    private const val KEY_SNI = "sni"
    private const val KEY_HELPER_PORT = "helper_endpoint_port"

    private fun prefs(context: Context): SharedPreferences =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun helperTunnelId(context: Context): Int = prefs(context).getInt(KEY_HELPER_ID, -1)

    fun setHelperTunnelId(context: Context, id: Int) =
        prefs(context).edit().putInt(KEY_HELPER_ID, id).apply()

    fun transport(context: Context): WarpCore.Transport =
        WarpCore.Transport.entries.firstOrNull {
            it.key == prefs(context).getString(KEY_TRANSPORT, WarpCore.Transport.AUTO.key)
        } ?: WarpCore.Transport.AUTO

    fun setTransport(context: Context, value: WarpCore.Transport) =
        prefs(context).edit().putString(KEY_TRANSPORT, value.key).apply()

    fun scan(context: Context): String =
        prefs(context).getString(KEY_SCAN, "balanced") ?: "balanced"

    fun setScan(context: Context, value: String) =
        prefs(context).edit().putString(KEY_SCAN, value).apply()

    fun noize(context: Context): String =
        prefs(context).getString(KEY_NOIZE, "balanced") ?: "balanced"

    fun setNoize(context: Context, value: String) =
        prefs(context).edit().putString(KEY_NOIZE, value).apply()

    fun sni(context: Context): String = prefs(context).getString(KEY_SNI, "").orEmpty()

    fun setSni(context: Context, value: String) =
        prefs(context).edit().putString(KEY_SNI, value.trim()).apply()

    /** Endpoint port override for the helper tunnel; 0 = keep config's port. */
    fun helperPort(context: Context): Int = prefs(context).getInt(KEY_HELPER_PORT, 0)

    fun setHelperPort(context: Context, port: Int) =
        prefs(context).edit().putInt(KEY_HELPER_PORT, port).apply()

    val HELPER_PORT_OPTIONS = listOf(0, 443, 53, 80, 123, 1194, 51820)
}
