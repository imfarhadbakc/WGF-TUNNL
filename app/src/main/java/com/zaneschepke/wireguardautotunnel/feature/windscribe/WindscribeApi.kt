package com.zaneschepke.wireguardautotunnel.feature.windscribe

import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject

/**
 * Minimal client for Windscribe's app API, written for WGF Tunnel from the
 * request shapes used by Windscribe's own open-source clients. This is an
 * unofficial integration: it uses the user's own account, sends the password
 * only to Windscribe over HTTPS during login, and never stores or logs it.
 */
enum class WsError {
    NETWORK,
    AUTH,
    TWO_FA,
    CAPTCHA,
    CAPTCHA_PICTURE,
    ACCOUNT_UNAVAILABLE,
    RATE_LIMITED,
    KEY_LIMIT,
    NO_SERVERS,
    CONFIG,
}

class WsException(val error: WsError, val apiCode: Int = 0) :
    Exception("Windscribe $error" + if (apiCode != 0) " ($apiCode)" else "")

data class WsSession(
    val authHash: String,
    val username: String,
    val premium: Boolean,
    val allowedLocationIds: Set<String> = emptySet(),
    val email: String = "",
    val trafficUsedBytes: Long? = null,
    val trafficMaxBytes: Long? = null,
    val plan: String = "",
    val expiry: String = "",
)

data class WsAuthChallenge(val token: String, val captchaArt: String?)

data class WsServer(
    val countryCode: String,
    val city: String,
    val nick: String,
    val host: String,
    val endpointIp: String,
    val wgPublicKey: String,
    val load: Int?,
)

data class WsWgInit(
    val presharedKey: String,
    val addressV4: String,
    val addressV6: String?,
    val allowedIps: List<String>,
)

class WindscribeApi {
    private var stickyHost = 0

    /** Step 1 of login: fetch an auth token and, usually, an ASCII captcha. */
    suspend fun requestAuth(username: String): WsAuthChallenge {
        val data =
            call(
                "POST",
                "AuthToken/login",
                listOf("username" to username.trim(), "captcha_type" to "ascii"),
                bearer = null,
            )
        val token = data.str("token")
        if (token.isBlank()) throw WsException(WsError.CONFIG)
        val captcha = data["captcha"] as? JsonObject
        if (captcha == null) return WsAuthChallenge(token, null)
        val art = decodeCaptchaArt(captcha.str("ascii_art"))
        if (art.isBlank()) throw WsException(WsError.CAPTCHA_PICTURE)
        return WsAuthChallenge(token, art)
    }

    /** Step 2 of login: exchange credentials + captcha answer for a session. */
    suspend fun login(
        username: String,
        password: String,
        twoFaCode: String,
        challenge: WsAuthChallenge,
        captchaSolution: String,
    ): WsSession {
        val data =
            call(
                "POST",
                "Session",
                listOf(
                    "username" to username.trim(),
                    "password" to password,
                    "2fa_code" to normalizeCode(twoFaCode),
                    "session_type_id" to SESSION_TYPE_ID,
                    "secure_token" to challenge.token,
                    "secure_token_sig" to sha256Hex(challenge.token + SIGNATURE_TOKEN),
                    "captcha_solution" to normalizeCode(captchaSolution),
                ),
                bearer = null,
            )
        return parseSession(data, authHash = null, fallbackUsername = username.trim())
    }

    /** Revalidate/refresh a saved session; keeps the saved auth hash. */
    suspend fun refreshSession(saved: WsSession): WsSession {
        val data = call("GET", "Session", emptyList(), bearer = saved.authHash)
        val fresh = parseSession(data, authHash = saved.authHash, fallbackUsername = saved.username)
        return fresh.copy(
            allowedLocationIds =
                fresh.allowedLocationIds.ifEmpty { saved.allowedLocationIds },
            email = fresh.email.ifBlank { saved.email },
            trafficUsedBytes = fresh.trafficUsedBytes ?: saved.trafficUsedBytes,
            trafficMaxBytes = fresh.trafficMaxBytes ?: saved.trafficMaxBytes,
            plan = fresh.plan.ifBlank { saved.plan },
            expiry = fresh.expiry.ifBlank { saved.expiry },
        )
    }

    /**
     * Locations the account may use, one best (least loaded) node per
     * datacenter, nearest-to-Iran countries first.
     */
    suspend fun fetchServers(session: WsSession): List<WsServer> {
        val locationsData = call("GET", "Inventory/locations", emptyList(), session.authHash)
        val serversData = call("GET", "Inventory/servers", emptyList(), session.authHash)

        data class Dc(
            val id: String,
            val countryCode: String,
            val city: String,
            val nick: String,
            val wgPubKey: String,
        )

        val allowedDcs = mutableMapOf<String, Dc>()
        for (locEl in locationsData.arr("locations")) {
            val loc = locEl as? JsonObject ?: continue
            val locId = loc.str("id")
            val locAllowed =
                session.premium || loc.int("premium_only") == 0 ||
                    locId in session.allowedLocationIds
            if (!locAllowed) continue
            for (dcEl in loc.arr("datacenters")) {
                val dc = dcEl as? JsonObject ?: continue
                val dcAllowed =
                    dc.int("status") == 1 &&
                        (session.premium || dc.int("premium") == 0 ||
                            locId in session.allowedLocationIds)
                if (!dcAllowed) continue
                val wgPubKey = dc.str("wg_pubkey")
                if (!isValidWgKey(wgPubKey)) continue
                val id = dc.str("id")
                if (id.isBlank()) continue
                allowedDcs[id] =
                    Dc(
                        id = id,
                        countryCode = loc.str("country_code").uppercase(),
                        city = dc.str("city"),
                        nick = dc.str("nick"),
                        wgPubKey = wgPubKey,
                    )
            }
        }

        val bestByDc = mutableMapOf<String, WsServer>()
        val seenNodes = mutableSetOf<String>()
        for (nodeEl in serversData.arr("servers")) {
            val node = nodeEl as? JsonObject ?: continue
            val dc = allowedDcs[node.str("dc_id")] ?: continue
            if (node.int("fd") == 1) continue
            val host = node.str("host")
            val ip3 = node.str("ip3")
            if (host.isBlank() || ip3.isBlank()) continue
            val nodeKey = node.str("id").ifBlank { host }
            if (!seenNodes.add(nodeKey)) continue
            val load = node.str("net_load").toIntOrNull()
            val candidate =
                WsServer(dc.countryCode, dc.city, dc.nick, host, ip3, dc.wgPubKey, load)
            val current = bestByDc[dc.id]
            if (current == null || (load ?: 100) < (current.load ?: 100)) {
                bestByDc[dc.id] = candidate
            }
        }

        val servers = bestByDc.values.toList()
        if (servers.isEmpty()) throw WsException(WsError.NO_SERVERS)
        return servers.sortedWith(
            compareBy<WsServer> { nearBucket(it.countryCode) }
                .thenBy { it.load ?: 100 }
                .thenBy { it.countryCode }
                .thenBy { it.city }
        )
    }

    /** WireGuard port from PortMap; 443 if listed or on any failure. */
    suspend fun fetchWgPort(session: WsSession): Int {
        val data =
            try {
                call("GET", "PortMap", listOf("version" to "6"), session.authHash)
            } catch (e: WsException) {
                return WG_PORT
            }
        for (el in data.arr("portmap")) {
            val entry = el as? JsonObject ?: continue
            val name = entry.str("protocol").ifBlank { entry.str("heading") }
            if (!name.equals("wg", true) && !name.equals("wireguard", true)) continue
            val ports =
                entry.arr("ports").mapNotNull {
                    (it as? JsonPrimitive)?.contentOrNull?.toIntOrNull()
                }.filter { it in 1..65535 }
            if (ports.isEmpty()) return WG_PORT
            return if (WG_PORT in ports) WG_PORT else ports.first()
        }
        return WG_PORT
    }

    /** Register (or re-register) our WireGuard public key for this account. */
    suspend fun initWireGuard(
        session: WsSession,
        publicKeyBase64: String,
        deviceId: String,
    ): WsWgInit {
        val data =
            call(
                "POST",
                "WgConfigs/init",
                listOf("wg_pubkey" to publicKeyBase64, "device_id" to deviceId),
                session.authHash,
            )
        val config = data["config"] as? JsonObject ?: throw WsException(WsError.CONFIG)
        val psk = config.str("PresharedKey")
        if (!isValidWgKey(psk)) throw WsException(WsError.CONFIG)
        val cidrV4 =
            config.arr("HashedCIDR").firstOrNull()?.let {
                (it as? JsonPrimitive)?.contentOrNull
            } ?: throw WsException(WsError.CONFIG)
        val pubKeyBytes =
            try {
                Base64.getDecoder().decode(publicKeyBase64)
            } catch (e: Exception) {
                throw WsException(WsError.CONFIG)
            }
        val addressV4 =
            deriveAddressV4(cidrV4, pubKeyBytes) ?: throw WsException(WsError.CONFIG)
        val cidrV6 =
            config.arr("HashedCIDRv6").firstOrNull()?.let {
                (it as? JsonPrimitive)?.contentOrNull
            }
        val addressV6 = cidrV6?.let { deriveAddressV6(it, pubKeyBytes) }
        var allowedIps =
            config.str("AllowedIPs").split(',').map { it.trim() }.filter { it.isNotEmpty() }
        if (allowedIps.isEmpty()) allowedIps = listOf("0.0.0.0/0")
        if (addressV6 != null && allowedIps.none { it.contains(':') }) {
            allowedIps = allowedIps + "::/0"
        }
        return WsWgInit(psk, addressV4, addressV6, allowedIps)
    }

    private fun parseSession(
        data: JsonObject,
        authHash: String?,
        fallbackUsername: String,
    ): WsSession {
        val hash = authHash ?: data.str("session_auth_hash")
        if (hash.isBlank()) throw WsException(WsError.CONFIG)
        val alc =
            (data["alc"] as? JsonArray)?.mapNotNull {
                (it as? JsonPrimitive)?.contentOrNull
            }?.toSet() ?: emptySet()
        val plan =
            listOf("plan", "plan_name", "billing_plan")
                .map { data.str(it) }
                .firstOrNull { it.isNotBlank() && it.toLongOrNull() == null } ?: ""
        val expiry =
            listOf("premium_expiry_date", "expiry_date", "expiry", "expire_date")
                .map { data.str(it) }
                .firstOrNull { it.isNotBlank() } ?: ""
        return WsSession(
            authHash = hash,
            username = data.str("username").ifBlank { fallbackUsername },
            premium = data.int("is_premium") == 1,
            allowedLocationIds = alc,
            email = data.str("email"),
            trafficUsedBytes = data.longOrNull("traffic_used"),
            trafficMaxBytes = data.longOrNull("traffic_max"),
            plan = plan,
            expiry = expiry,
        )
    }

    /**
     * One API call with host failover. A typed API error is final; only
     * transport/parse failures try the backup host.
     */
    private suspend fun call(
        method: String,
        endpoint: String,
        fields: List<Pair<String, String>>,
        bearer: String?,
    ): JsonObject =
        withContext(Dispatchers.IO) {
            var lastFailure: Exception? = null
            val order = listOf(stickyHost, 1 - stickyHost)
            for (hostIndex in order) {
                try {
                    val result = callOnHost(HOSTS[hostIndex], method, endpoint, fields, bearer)
                    stickyHost = hostIndex
                    return@withContext result
                } catch (e: WsException) {
                    throw e
                } catch (e: Exception) {
                    lastFailure = e
                }
            }
            throw WsException(WsError.NETWORK).apply { initCause(lastFailure) }
        }

    private fun callOnHost(
        host: String,
        method: String,
        endpoint: String,
        fields: List<Pair<String, String>>,
        bearer: String?,
    ): JsonObject {
        val time = (System.currentTimeMillis() / 1000).toString()
        val allFields =
            fields.filter { it.second.isNotEmpty() }.sortedBy { it.first } +
                listOf(
                    "time" to time,
                    "client_auth_hash" to md5Hex(CLIENT_AUTH_SECRET + time),
                    "platform" to PLATFORM,
                    "app_version" to APP_VERSION,
                )
        val encoded = allFields.joinToString("&") { "${formEncode(it.first)}=${formEncode(it.second)}" }
        val url =
            if (method == "GET") URL("https://$host/$endpoint?$encoded")
            else URL("https://$host/$endpoint")
        val conn = url.openConnection() as HttpURLConnection
        try {
            conn.requestMethod = method
            conn.connectTimeout = 15_000
            conn.readTimeout = 30_000
            conn.setRequestProperty("User-Agent", USER_AGENT)
            conn.setRequestProperty("Accept", "*/*")
            if (!bearer.isNullOrBlank()) {
                conn.setRequestProperty("Authorization", "Bearer $bearer")
            }
            if (method != "GET") {
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
                conn.outputStream.use { it.write(encoded.toByteArray(Charsets.UTF_8)) }
            }
            val stream =
                try {
                    conn.inputStream
                } catch (e: Exception) {
                    conn.errorStream ?: throw e
                }
            val body =
                BufferedReader(InputStreamReader(stream, Charsets.UTF_8)).use { it.readText() }
            if (body.isBlank()) throw IllegalStateException("empty response")
            val root = Json.parseToJsonElement(body).jsonObject
            val errorCode = root.int("errorCode")
            if (errorCode != 0) throw WsException(mapError(errorCode), errorCode)
            return root["data"] as? JsonObject ?: throw WsException(WsError.CONFIG)
        } finally {
            conn.disconnect()
        }
    }

    private fun mapError(code: Int): WsError =
        when (code) {
            701, 702, 502 -> WsError.AUTH
            703, 706, 1700 -> WsError.ACCOUNT_UNAVAILABLE
            707 -> WsError.RATE_LIMITED
            708 -> WsError.CAPTCHA
            1310, 1311, 1312 -> WsError.CONFIG
            1313 -> WsError.KEY_LIMIT
            1340, 1341 -> WsError.TWO_FA
            else -> WsError.AUTH
        }

    companion object {
        private const val PLATFORM = "android"
        private const val APP_VERSION = "4.4"
        private const val SESSION_TYPE_ID = "4"
        private const val USER_AGENT = "Windscribe/4.4 (android)"
        private const val WG_PORT = 443
        const val TUNNEL_DNS = "10.255.255.1"
        private val HOSTS = listOf("api.windscribe.com", "api.totallyacdn.com")

        // Public wsnet client constants (settings.h serverSharedKey /
        // signatureToken), published in Windscribe's open-source clients.
        // They identify the client family, not any user account.
        private const val CLIENT_AUTH_SECRET = "952b4412f002315aa50751032fcaab03"
        private const val SIGNATURE_TOKEN = "if_you_copy_this_you_might_die_a_painful_death"

        private val NEAR =
            listOf(
                "TR", "AE", "BG", "RO", "GR", "AT", "HU", "DE", "CH", "NL", "FR", "GB",
                "BE", "IT", "PL", "CZ", "NO", "SE", "DK", "FI", "ES",
            )

        private fun nearBucket(countryCode: String): Int {
            val idx = NEAR.indexOf(countryCode)
            return if (idx < 0) Int.MAX_VALUE / 2 else idx / 4
        }
    }
}

// ---- small helpers (own implementations) ----

private fun JsonObject.str(key: String): String =
    (this[key] as? JsonPrimitive)?.contentOrNull ?: ""

private fun JsonObject.int(key: String): Int = str(key).toIntOrNull() ?: 0

private fun JsonObject.longOrNull(key: String): Long? =
    str(key).toLongOrNull()?.takeIf { it >= 0 }

private fun JsonObject.arr(key: String): JsonArray = this[key] as? JsonArray ?: JsonArray(emptyList())

private fun md5Hex(input: String): String =
    MessageDigest.getInstance("MD5").digest(input.toByteArray(Charsets.UTF_8))
        .joinToString("") { "%02x".format(it) }

private fun sha256Hex(input: String): String =
    MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
        .joinToString("") { "%02x".format(it) }

private fun formEncode(value: String): String {
    val sb = StringBuilder()
    for (b in value.toByteArray(Charsets.UTF_8)) {
        val c = b.toInt().toChar()
        when {
            c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9' || c == '*' || c == '-' ||
                c == '.' || c == '_' -> sb.append(c)
            c == ' ' -> sb.append('+')
            else -> sb.append("%%%02X".format(b.toInt() and 0xFF))
        }
    }
    return sb.toString()
}

/** Strip whitespace and fold Persian/Arabic-Indic digits to ASCII. */
internal fun normalizeCode(raw: String): String {
    val sb = StringBuilder()
    for (c in raw) {
        when {
            c.isWhitespace() -> Unit
            c in '\u06F0'..'\u06F9' -> sb.append('0' + (c - '\u06F0'))
            c in '\u0660'..'\u0669' -> sb.append('0' + (c - '\u0660'))
            else -> sb.append(c)
        }
    }
    return sb.toString()
}

/** Captcha art may arrive plain or base64-encoded; accept either. */
internal fun decodeCaptchaArt(raw: String): String {
    if (raw.isBlank()) return ""
    val compact = raw.filter { !it.isWhitespace() }
    val padded =
        when (compact.length % 4) {
            2 -> "$compact=="
            3 -> "$compact="
            else -> compact
        }
    val decoded =
        try {
            String(Base64.getDecoder().decode(padded), Charsets.UTF_8)
        } catch (e: Exception) {
            null
        }
    if (
        decoded != null && decoded.isNotBlank() && decoded.contains('\n') &&
            decoded.all { it == '\n' || it == '\r' || it == '\t' || it.code in 0x20..0x7E }
    ) {
        return decoded.replace("\r\n", "\n")
    }
    return raw
}

internal fun isValidWgKey(key: String): Boolean {
    if (key.length != 44 || !key.endsWith("=")) return false
    return try {
        Base64.getDecoder().decode(key).size == 32
    } catch (e: Exception) {
        false
    }
}

/** Client IPv4 = CIDR network bits + host bits from SHA-256(public key). */
internal fun deriveAddressV4(cidr: String, publicKeyBytes: ByteArray): String? {
    val parts = cidr.split('/')
    if (parts.size != 2) return null
    val prefix = parts[1].toIntOrNull() ?: return null
    if (prefix !in 0..32) return null
    val octets = parts[0].split('.').map { it.toIntOrNull() ?: return null }
    if (octets.size != 4 || octets.any { it !in 0..255 }) return null
    var network = 0L
    for (o in octets) network = (network shl 8) or o.toLong()
    val hash = MessageDigest.getInstance("SHA-256").digest(publicKeyBytes)
    var hashInt = 0L
    for (i in 0..3) hashInt = (hashInt shl 8) or (hash[i].toLong() and 0xFF)
    val hostMask = if (prefix == 32) 0L else (1L shl (32 - prefix)) - 1
    val address = (network and hostMask.inv() and 0xFFFFFFFFL) or (hashInt and hostMask)
    val rendered =
        (24 downTo 0 step 8).joinToString(".") { ((address shr it) and 0xFF).toString() }
    return "$rendered/32"
}

/** Client IPv6 = CIDR prefix bits + remaining bits from SHA-256(public key). */
internal fun deriveAddressV6(cidr: String, publicKeyBytes: ByteArray): String? {
    val parts = cidr.split('/')
    if (parts.size != 2) return null
    val prefix = parts[1].toIntOrNull() ?: return null
    if (prefix !in 0..128) return null
    val networkBytes = parseIpv6(parts[0]) ?: return null
    val hash = MessageDigest.getInstance("SHA-256").digest(publicKeyBytes)
    val out = ByteArray(16)
    for (bit in 0 until 128) {
        // Official WireguardUtil: host bits come from the hash starting at
        // bit 0 of the hash, i.e. hash bit (bit - prefix), not hash bit `bit`.
        val set =
            if (bit < prefix) {
                (networkBytes[bit / 8].toInt() shr (7 - bit % 8)) and 1 == 1
            } else {
                val hashBit = bit - prefix
                hashBit < 256 &&
                    (hash[hashBit / 8].toInt() shr (7 - hashBit % 8)) and 1 == 1
            }
        if (set) {
            out[bit / 8] = (out[bit / 8].toInt() or (1 shl (7 - bit % 8))).toByte()
        }
    }
    val groups =
        (0 until 8).joinToString(":") {
            val v = ((out[it * 2].toInt() and 0xFF) shl 8) or (out[it * 2 + 1].toInt() and 0xFF)
            v.toString(16)
        }
    return "$groups/128"
}

private fun parseIpv6(text: String): ByteArray? {
    val halves = text.split("::")
    if (halves.size > 2) return null
    fun parseSide(side: String): List<Int>? {
        if (side.isEmpty()) return emptyList()
        return side.split(':').map { it.toIntOrNull(16)?.takeIf { v -> v in 0..0xFFFF } ?: return null }
    }
    val left = parseSide(halves[0]) ?: return null
    val right = if (halves.size == 2) parseSide(halves[1]) ?: return null else emptyList()
    val groups =
        if (halves.size == 2) {
            if (left.size + right.size > 8) return null
            left + List(8 - left.size - right.size) { 0 } + right
        } else {
            if (left.size != 8) return null
            left
        }
    val bytes = ByteArray(16)
    groups.forEachIndexed { i, v ->
        bytes[i * 2] = (v shr 8).toByte()
        bytes[i * 2 + 1] = v.toByte()
    }
    return bytes
}
