package com.zaneschepke.wireguardautotunnel.feature.windscribe

import com.wgtunnel.parser.AmneziaPresets
import com.wgtunnel.parser.crypto.Key
import com.zaneschepke.wireguardautotunnel.domain.model.TunnelConfig
import com.zaneschepke.wireguardautotunnel.domain.repository.TunnelRepository
import java.util.UUID

/**
 * Turns a Windscribe session into WG Tunnel tunnels: one per datacenter the
 * account may use, all sharing one registered WireGuard keypair, each with
 * the AmneziaWG "compatibility" preset that is safe against standard
 * WireGuard servers (client-side junk packets only; S/H stay standard).
 *
 * Refresh preserves user edits: for an existing tunnel only the base
 * Windscribe fields (keys, address, endpoint) are replaced in the config
 * text; Amnezia parameters and any other lines the user changed stay.
 */
class WindscribeSync(
    private val api: WindscribeApi,
    private val store: WindscribeStore,
    private val tunnelRepository: TunnelRepository,
) {
    /** Returns the number of tunnels created or updated. */
    suspend fun provision(session: WsSession): Int {
        val stored = store.load()
        var privateKey = stored?.privateKey.orEmpty()
        var publicKey = stored?.publicKey.orEmpty()
        if (privateKey.isBlank() || publicKey.isBlank()) {
            val generated = Key.generatePrivateKey()
            privateKey = generated.toBase64()
            publicKey = Key.generatePublicKey(generated).toBase64()
        }
        val deviceId = stored?.deviceId?.ifBlank { null } ?: UUID.randomUUID().toString()

        val init =
            try {
                api.initWireGuard(session, publicKey, deviceId)
            } catch (e: WsException) {
                // Re-registering the same key should be harmless, but if the
                // API refuses (e.g. key limit) fall back to the stored
                // registration instead of losing working tunnels.
                stored?.init?.takeIf { stored.publicKey == publicKey } ?: throw e
            }

        val servers = api.fetchServers(session)
        val port = api.fetchWgPort(session)

        val usedNames = mutableSetOf<String>()
        var count = 0
        for (server in servers) {
            var name = tunnelName(server)
            if (!usedNames.add(name)) {
                var suffix = 2
                while (!usedNames.add("$name $suffix")) suffix++
                name = "$name $suffix"
            }
            val freshConfig = buildConfig(privateKey, init, server, port)
            val existing = tunnelRepository.findByTunnelName(name)
            if (existing == null) {
                tunnelRepository.save(TunnelConfig(name = name, quickConfig = freshConfig))
            } else {
                tunnelRepository.save(
                    existing.copy(quickConfig = mergePreservingUserEdits(existing.quickConfig, freshConfig))
                )
            }
            count++
        }

        store.save(
            WsStoredState(
                session = session,
                privateKey = privateKey,
                publicKey = publicKey,
                deviceId = deviceId,
                init = init,
            )
        )
        return count
    }

    private fun tunnelName(server: WsServer): String {
        val place =
            listOf(server.countryCode, server.city)
                .filter { it.isNotBlank() }
                .joinToString(" ")
        val nick =
            server.nick.takeIf { it.isNotBlank() && !it.equals(server.city, ignoreCase = true) }
        return if (nick != null) "Windscribe $place ($nick)" else "Windscribe $place"
    }

    private fun buildConfig(
        privateKey: String,
        init: WsWgInit,
        server: WsServer,
        port: Int,
    ): String {
        val addresses =
            listOfNotNull(init.addressV4, init.addressV6).joinToString(", ")
        return buildString {
            appendLine("[Interface]")
            appendLine("PrivateKey = $privateKey")
            appendLine("Address = $addresses")
            appendLine("DNS = ${WindscribeApi.TUNNEL_DNS}")
            appendLine("MTU = 1280")
            // AmneziaWG compatibility preset: junk packets are client-side
            // only; S1-S4/H1-H4 must stay at standard WireGuard values or
            // Windscribe's servers will silently drop the handshake.
            appendLine("Jc = 10")
            appendLine("Jmin = 40")
            appendLine("Jmax = 90")
            // Signature packets that make the flow start like QUIC; client-side
            // only, safe against standard WireGuard servers, and the part that
            // matters most where plain WireGuard handshakes are DPI-dropped.
            appendLine("I1 = ${AmneziaPresets.Mimic.QUIC.i1}")
            AmneziaPresets.Mimic.QUIC.i2?.takeIf { it.isNotBlank() }?.let {
                appendLine("I2 = $it")
            }
            appendLine("S1 = 0")
            appendLine("S2 = 0")
            appendLine("S3 = 0")
            appendLine("S4 = 0")
            appendLine("H1 = 1")
            appendLine("H2 = 2")
            appendLine("H3 = 3")
            appendLine("H4 = 4")
            appendLine()
            appendLine("[Peer]")
            appendLine("PublicKey = ${server.wgPublicKey}")
            appendLine("PresharedKey = ${init.presharedKey}")
            appendLine("Endpoint = ${server.endpointIp}:$port")
            appendLine("AllowedIPs = ${init.allowedIps.joinToString(", ")}")
            appendLine("PersistentKeepalive = 25")
        }.trimEnd() + "\n"
    }

}

/**
 * Replace base Windscribe fields in an existing config, keeping every
 * other line (Amnezia params, DNS, MTU, AllowedIPs, ...) as the user
 * left it.
 */
internal fun mergePreservingUserEdits(existing: String, fresh: String): String {
    val freshValues = parseConfigValues(fresh)
    val replaceInInterface = setOf("PrivateKey", "Address")
    val replaceInPeer = setOf("PublicKey", "PresharedKey", "Endpoint")
    var section = ""
    val seen = mutableSetOf<String>()
    val out = mutableListOf<String>()
    for (line in existing.lines()) {
        val trimmed = line.trim()
        if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
            section = trimmed.removeSurrounding("[", "]")
            out.add(line)
            continue
        }
        val key = trimmed.substringBefore('=').trim()
        val shouldReplace =
            (section.equals("Interface", true) && key in replaceInInterface) ||
                (section.equals("Peer", true) && key in replaceInPeer)
        val freshValue = freshValues[section.lowercase() to key]
        if (shouldReplace && freshValue != null) {
            out.add("$key = $freshValue")
            seen.add(section.lowercase() + ":" + key)
        } else {
            out.add(line)
        }
    }
    // Preset upgrade: tunnels created before the QUIC-mimic preset have no
    // I1; add the fresh I1/I2 lines right after the Interface header.
    val existingKeys = parseConfigValues(existing).keys.map { it.second }.toSet()
    if ("I1" !in existingKeys) {
        val freshI1 = freshValues["interface" to "I1"]
        val freshI2 = freshValues["interface" to "I2"]
        if (freshI1 != null) {
            val upgraded = mutableListOf<String>()
            var inserted = false
            for (line in out) {
                upgraded.add(line)
                if (!inserted && line.trim().equals("[Interface]", true)) {
                    upgraded.add("I1 = $freshI1")
                    if (freshI2 != null && "I2" !in existingKeys) upgraded.add("I2 = $freshI2")
                    inserted = true
                }
            }
            out.clear()
            out.addAll(upgraded)
        }
    }
    // If the existing config was missing base fields entirely, the
    // merge above cannot fix it; fall back to the fresh config but
    // carry over any Amnezia lines the user had set.
    val required =
        listOf(
            "interface:PrivateKey", "interface:Address",
            "peer:PublicKey", "peer:PresharedKey", "peer:Endpoint",
        )
    if (!seen.containsAll(required)) {
        val amneziaKeys =
            setOf(
                "Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4",
                "H1", "H2", "H3", "H4", "I1", "I2", "I3", "I4", "I5",
            )
        val userAmnezia =
            parseConfigValues(existing)
                .filterKeys { (sectionKey, key) ->
                    sectionKey == "interface" && key in amneziaKeys
                }
        if (userAmnezia.isEmpty()) return fresh
        return fresh.lines().joinToString("\n") { line ->
            val key = line.substringBefore('=').trim()
            val userValue = userAmnezia["interface" to key]
            if (userValue != null) "$key = $userValue" else line
        }
    }
    return out.joinToString("\n").trimEnd() + "\n"
}

private fun parseConfigValues(config: String): Map<Pair<String, String>, String> {
    var section = ""
    val values = mutableMapOf<Pair<String, String>, String>()
    for (line in config.lines()) {
        val trimmed = line.trim()
        if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
            section = trimmed.removeSurrounding("[", "]").lowercase()
            continue
        }
        if ('=' in trimmed) {
            val key = trimmed.substringBefore('=').trim()
            val value = trimmed.substringAfter('=').trim()
            if (key.isNotEmpty()) values[section to key] = value
        }
    }
    return values
}
