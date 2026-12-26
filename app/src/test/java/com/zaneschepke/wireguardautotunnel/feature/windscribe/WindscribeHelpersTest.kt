package com.zaneschepke.wireguardautotunnel.feature.windscribe

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class WindscribeHelpersTest {
    @Test
    fun normalizeCodeFoldsPersianDigits() {
        assertEquals("12345", normalizeCode("۱۲ ۳۴۵"))
        assertEquals("Ab12", normalizeCode(" Ab ١٢ "))
    }

    @Test
    fun decodeCaptchaArtAcceptsBase64AndPlain() {
        val encoded = "ICBffF8gIAogfF98X3wgCg=="
        assertTrue(decodeCaptchaArt(encoded).contains("_|_"))
        val plain = " _|_\n|_|_|"
        assertEquals(plain, decodeCaptchaArt(plain))
    }

    @Test
    fun deriveAddressV4UsesHashedHostBits() {
        val pubKey = ByteArray(32) { it.toByte() }
        assertEquals("10.77.205.41/32", deriveAddressV4("10.64.0.0/10", pubKey))
    }

    @Test
    fun mergePreservesUserAmneziaEdits() {
        val existing =
            """
            [Interface]
            PrivateKey = old
            Address = 10.0.0.2/32
            DNS = 1.1.1.1
            Jc = 9
            Jmin = 20
            Jmax = 80
            S1 = 0
            H1 = 1

            [Peer]
            PublicKey = oldpub
            PresharedKey = oldpsk
            Endpoint = 1.2.3.4:443
            AllowedIPs = 0.0.0.0/0
            PersistentKeepalive = 15
            """.trimIndent()
        val fresh =
            """
            [Interface]
            PrivateKey = new
            Address = 10.9.9.9/32
            DNS = 10.255.255.1
            Jc = 6

            [Peer]
            PublicKey = newpub
            PresharedKey = newpsk
            Endpoint = 5.6.7.8:443
            AllowedIPs = 0.0.0.0/0
            PersistentKeepalive = 25
            """.trimIndent()
        val merged = mergePreservingUserEdits(existing, fresh)
        assertTrue(merged.contains("PrivateKey = new"))
        assertTrue(merged.contains("Endpoint = 5.6.7.8:443"))
        assertTrue(merged.contains("Jc = 9"))
        assertTrue(merged.contains("Jmax = 80"))
        assertTrue(merged.contains("DNS = 1.1.1.1"))
        assertTrue(merged.contains("PersistentKeepalive = 15"))
    }
}
