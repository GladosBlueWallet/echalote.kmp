package io.bluewallet.echalote

import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class TlsClientHelloTest {
    @Test
    fun clientHello_includes_sni_when_host_is_set() =
        runTest {
            val tls = TlsClientDuplex("check.torproject.org")
            try {
                val rec = tls.inner.read(16 * 1024)
                val host = "check.torproject.org".encodeToByteArray()
                assertTrue(indexOfBytes(rec, host) >= 0)
            } finally {
                tls.close()
            }
        }

    @Test
    fun clientHello_omits_sni_when_host_is_absent() =
        runTest {
            val tls = TlsClientDuplex()
            try {
                val rec = tls.inner.read(16 * 1024)
                val host = "check.torproject.org".encodeToByteArray()
                assertTrue(indexOfBytes(rec, host) < 0)
            } finally {
                tls.close()
            }
        }

    @Test
    fun wrapTls_timesOutIfServerSilent() =
        runTest {
            val (pub, priv) = pairedByteDuplexes()
            try {
                val ex =
                    kotlin.test.assertFails {
                        wrapTls(pub, "example.com", Abort())
                    }
                assertTrue(ex.message?.contains("timed out", ignoreCase = true) == true)
            } finally {
                pub.close()
                priv.close()
            }
        }

    @Test
    fun close_notify_is_not_a_tls_pump_error() {
        assertNull(tlsPumpError(TlsCloseNotify()))
        val other = TlsAlertError("TLS alert level=2 desc=40")
        assertEquals(other, tlsPumpError(other))
    }

    /** The Tor OR link hello (no host, TorLink) must stay byte-identical: RSA suite only, RSA sig_algs only. */
    @Test
    fun torLinkClientHello_isUnchanged() =
        runTest {
            assertEquals(TOR_LINK_HELLO_MASKED, firstRecordHex(TlsClientDuplex(trust = TlsTrust.TorLink)))
        }

    @Test
    fun webPkiClientHello_offersEcdsaSuiteAndSignatures() =
        runTest {
            val webPki = firstRecordHex(TlsClientDuplex("echalote.test"))
            assertTrue(webPki.contains("0004c030c02c"), webPki) // cipher_suites: C030, C02C
            assertTrue(webPki.contains("000d000a00080401050104030503"), webPki) // signature_algorithms
            val isolated = firstRecordHex(TlsClientDuplex("echalote.test", trust = TlsTrust.WebPkiIsolated))
            assertTrue(isolated.contains("0004c030c02c"), isolated)
        }

    /** First record the client writes, hex, with the 32-byte client random zeroed. */
    private suspend fun firstRecordHex(tls: TlsClientDuplex): String {
        try {
            val rec = tls.inner.read(16 * 1024)
            for (i in 11 until 43) rec[i] = 0
            return rec.joinToString("") { (it.toInt() and 0xff).toString(16).padStart(2, '0') }
        } finally {
            tls.close()
        }
    }

    private fun indexOfBytes(
        haystack: ByteArray,
        needle: ByteArray,
    ): Int {
        if (needle.isEmpty() || haystack.size < needle.size) return -1
        outer@ for (i in 0..haystack.size - needle.size) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return i
        }
        return -1
    }

    private companion object {
        /** Recorded from master 51b796c. */
        const val TOR_LINK_HELLO_MASKED =
            "16030300540100005003030000000000000000000000000000000000000000000000000000000000000000000002c030010000" +
                "25000d0006000404010501000a000400020017000b0002010000170000ff0100010000230000"
    }
}
