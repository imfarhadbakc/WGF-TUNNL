package com.zaneschepke.wireguardautotunnel.feature.windscribe

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONArray
import org.json.JSONObject

/** Everything we persist for the Windscribe account (never the password). */
data class WsStoredState(
    val session: WsSession,
    val privateKey: String = "",
    val publicKey: String = "",
    val deviceId: String = "",
    val init: WsWgInit? = null,
)

/**
 * Stores the Windscribe session + our WireGuard keypair encrypted with an
 * Android Keystore AES-GCM key, in app-private preferences.
 */
class WindscribeStore(context: Context) {
    private val prefs =
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun load(): WsStoredState? {
        val blob = prefs.getString(KEY_BLOB, null) ?: return null
        return try {
            val json = JSONObject(decrypt(blob))
            val sessionJson = json.getJSONObject("session")
            val session =
                WsSession(
                    authHash = sessionJson.optString("authHash"),
                    username = sessionJson.optString("username"),
                    premium = sessionJson.optBoolean("premium"),
                    allowedLocationIds =
                        sessionJson.optJSONArray("alc").toStringSet(),
                    email = sessionJson.optString("email"),
                    trafficUsedBytes = sessionJson.optLongOrNull("trafficUsed"),
                    trafficMaxBytes = sessionJson.optLongOrNull("trafficMax"),
                    plan = sessionJson.optString("plan"),
                    expiry = sessionJson.optString("expiry"),
                )
            if (session.authHash.isBlank()) return null
            val initJson = json.optJSONObject("init")
            val init =
                initJson?.let {
                    WsWgInit(
                        presharedKey = it.optString("psk"),
                        addressV4 = it.optString("addr4"),
                        addressV6 = it.optString("addr6").ifBlank { null },
                        allowedIps = it.optJSONArray("allowed").toStringList()
                            .ifEmpty { listOf("0.0.0.0/0") },
                    )
                }
            WsStoredState(
                session = session,
                privateKey = json.optString("privateKey"),
                publicKey = json.optString("publicKey"),
                deviceId = json.optString("deviceId"),
                init = init,
            )
        } catch (e: Exception) {
            null
        }
    }

    fun save(state: WsStoredState) {
        val session = state.session
        val json =
            JSONObject()
                .put(
                    "session",
                    JSONObject()
                        .put("authHash", session.authHash)
                        .put("username", session.username)
                        .put("premium", session.premium)
                        .put("alc", JSONArray(session.allowedLocationIds.toList()))
                        .put("email", session.email)
                        .put("trafficUsed", session.trafficUsedBytes ?: JSONObject.NULL)
                        .put("trafficMax", session.trafficMaxBytes ?: JSONObject.NULL)
                        .put("plan", session.plan)
                        .put("expiry", session.expiry),
                )
                .put("privateKey", state.privateKey)
                .put("publicKey", state.publicKey)
                .put("deviceId", state.deviceId)
        state.init?.let { init ->
            json.put(
                "init",
                JSONObject()
                    .put("psk", init.presharedKey)
                    .put("addr4", init.addressV4)
                    .put("addr6", init.addressV6 ?: "")
                    .put("allowed", JSONArray(init.allowedIps)),
            )
        }
        prefs.edit().putString(KEY_BLOB, encrypt(json.toString())).apply()
    }

    fun clear() {
        prefs.edit().remove(KEY_BLOB).apply()
    }

    private fun secretKey(): SecretKey {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (keyStore.getEntry(KEY_ALIAS, null) as? KeyStore.SecretKeyEntry)?.let {
            return it.secretKey
        }
        val generator =
            KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(
                    KEY_ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .build()
        )
        return generator.generateKey()
    }

    private fun encrypt(plain: String): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, secretKey())
        val iv = cipher.iv
        val cipherText = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
        return Base64.encodeToString(iv + cipherText, Base64.NO_WRAP)
    }

    private fun decrypt(blob: String): String {
        val bytes = Base64.decode(blob, Base64.NO_WRAP)
        val iv = bytes.copyOfRange(0, 12)
        val cipherText = bytes.copyOfRange(12, bytes.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, secretKey(), GCMParameterSpec(128, iv))
        return String(cipher.doFinal(cipherText), Charsets.UTF_8)
    }

    private companion object {
        const val PREFS = "windscribe_store"
        const val KEY_BLOB = "state_blob"
        const val KEY_ALIAS = "wgf_windscribe_key"
    }
}

private fun JSONArray?.toStringList(): List<String> {
    if (this == null) return emptyList()
    return (0 until length()).mapNotNull { optString(it).ifBlank { null } }
}

private fun JSONArray?.toStringSet(): Set<String> = toStringList().toSet()

private fun JSONObject.optLongOrNull(key: String): Long? =
    if (has(key) && !isNull(key)) optLong(key).takeIf { it >= 0 } else null
