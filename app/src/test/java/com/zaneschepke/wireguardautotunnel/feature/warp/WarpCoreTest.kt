package com.zaneschepke.wireguardautotunnel.feature.warp

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class WarpCoreTest {

    @Test
    fun h3UsesHandshakeViaHelper() {
        val args =
            WarpCore.buildArgs(
                binaryPath = "/lib/libaether.so",
                configPath = "/files/aether.toml",
                transport = WarpCore.Transport.H3,
                scan = "balanced",
                noize = "gfw",
                sni = "",
            )
        assertTrue(args.containsAll(listOf("--masque", "--h3", "--handshake-via")))
        assertTrue(args.contains("socks5://127.0.0.1:25350"))
        assertFalse(args.contains("--upstream"))
        assertFalse(args.contains("--masque-sni"))
    }

    @Test
    fun h2UsesUpstreamAndFragmentNotHandshakeVia() {
        val args =
            WarpCore.buildArgs(
                binaryPath = "/lib/libaether.so",
                configPath = "/files/aether.toml",
                transport = WarpCore.Transport.H2,
                scan = "thorough",
                noize = "balanced",
                sni = "www.cloudflare.com",
            )
        assertTrue(args.containsAll(listOf("--h2", "--upstream", "--fragment")))
        assertFalse(args.contains("--handshake-via"))
        assertEquals("www.cloudflare.com", args[args.indexOf("--masque-sni") + 1])
    }

    @Test
    fun autoAttemptsH3ThenH2() {
        assertEquals(
            listOf(WarpCore.Transport.H3, WarpCore.Transport.H2),
            WarpCore.attemptsFor(WarpCore.Transport.AUTO),
        )
        assertEquals(
            listOf(WarpCore.Transport.H2),
            WarpCore.attemptsFor(WarpCore.Transport.H2),
        )
    }

    @Test
    fun logRedactsSecrets() {
        WarpState.clearLog()
        WarpState.log("PrivateKey = abc123secret")
        val snapshot = WarpState.snapshot()
        assertFalse(snapshot.contains("abc123secret"))
        assertTrue(snapshot.contains("***"))
        WarpState.clearLog()
    }
}
