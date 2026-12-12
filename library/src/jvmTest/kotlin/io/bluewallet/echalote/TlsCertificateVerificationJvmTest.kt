package io.bluewallet.echalote

import kotlinx.coroutines.runBlocking
import java.net.Socket
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class TlsCertificateVerificationJvmTest {
    private val caDer = tlsFixture("ca.der")

    @BeforeTest
    fun setUp() {
        resetTlsSessionCache()
        setTlsTrustAnchorsForTesting(listOf(caDer))
    }

    @AfterTest
    fun tearDown() {
        setTlsTrustAnchorsForTesting(null)
        resetTlsSessionCache()
    }

    private fun connect(
        server: TestTlsServer,
        host: String,
        trust: TlsTrust = TlsTrust.WebPki,
    ): ByteDuplex =
        runBlocking {
            val transport = SocketDuplex(Socket("127.0.0.1", server.port))
            try {
                wrapTlsWithTrust(transport, host, Abort(), trust)
            } catch (e: Throwable) {
                transport.close()
                throw e
            }
        }

    @Test
    fun validLeaf_withInjectedAnchor_isAccepted() {
        TestTlsServer("valid.p12").use { server ->
            val tls = connect(server, "echalote.test")
            try {
                val res = runBlocking { httpGetOver(tls, "echalote.test") }
                assertTrue(res.startsWith("HTTP/1.1 200"), res)
            } finally {
                tls.close()
            }
            assertNotNull(lookupTlsSession("echalote.test"), "a verified session may be cached")
        }
    }

    @Test
    fun failedIsolatedHandshake_keepsTheUntaggedCachedTicket() {
        rememberTlsSession(
            TlsResumption("echalote.test", ByteArray(48), ByteArray(32) { 1 }, ByteArray(0), ems = true, expiresAtMs = Long.MAX_VALUE),
        )
        TestTlsServer("selfsigned.p12").use { server ->
            assertFailsWith<TlsCertificateError> { connect(server, "echalote.test", TlsTrust.WebPkiIsolated) }
        }
        assertNotNull(lookupTlsSession("echalote.test"), "a failed isolated handshake must not touch the untagged ticket")
    }

    @Test
    fun ecdsaLeaf_handshakesOverTheEcdsaSuite() {
        setTlsTrustAnchorsForTesting(listOf(caDer, tlsFixture("ecca.der")))
        TestTlsServer("ecvalid.p12", suite = ECDSA_SUITE).use { server ->
            val tls = connect(server, "echalote.test")
            try {
                val res = runBlocking { httpGetOver(tls, "echalote.test") }
                assertTrue(res.startsWith("HTTP/1.1 200"), res)
            } finally {
                tls.close()
            }
        }
    }

    @Test
    fun ecdsaLeaf_fromAnUntrustedRoot_isRejected() {
        TestTlsServer("ecvalid.p12", suite = ECDSA_SUITE).use { server ->
            assertFailsWith<TlsCertificateError> { connect(server, "echalote.test") }
        }
    }

    @Test
    fun ecdsaOnlyServer_isRefusedOnTheTorLink() {
        TestTlsServer("ecvalid.p12", suite = ECDSA_SUITE).use { server ->
            assertFails { connect(server, "echalote.test", TlsTrust.TorLink) }
        }
    }

    /** The chain api.btcmedusa.com served (ECDSA P-256 leaf, P-384 intermediates) passes the JDK's own trust store. */
    @Test
    fun medusaEcdsaChain_verifiesAgainstTheJdkTrustStore() {
        setTlsTrustAnchorsForTesting(null)
        val chain = listOf("leaf", "ye2", "root-ye", "x2-cross").map { readTestFixture("medusa/$it.der") }
        if (currentEpochMillis() > X509Certificate.parse(chain[0]).notAfterMillis) return // captured leaf expires 2027-02-07
        runBlocking { verifyWebPkiChain(chain, "api.btcmedusa.com") }
        assertFailsWith<TlsCertificateError> { runBlocking { verifyWebPkiChain(chain, "other.test") } }
    }

    @Test
    fun validLeaf_wildcardSan_isAccepted() {
        TestTlsServer("valid.p12").use { server ->
            connect(server, "api.wild.echalote.test").close()
        }
    }

    @Test
    fun validLeaf_withoutInjectedAnchor_isRejected() {
        setTlsTrustAnchorsForTesting(null)
        TestTlsServer("valid.p12").use { server ->
            assertFailsWith<TlsCertificateError> { connect(server, "echalote.test") }
        }
    }

    @Test
    fun isolatedTrust_stillVerifiesAndNeverCachesASession() {
        TestTlsServer("selfsigned.p12").use { server ->
            assertFailsWith<TlsCertificateError> { connect(server, "echalote.test", TlsTrust.WebPkiIsolated) }
        }
        TestTlsServer("valid.p12").use { server ->
            val tls = connect(server, "echalote.test", TlsTrust.WebPkiIsolated)
            try {
                assertTrue(runBlocking { httpGetOver(tls, "echalote.test") }.startsWith("HTTP/1.1 200"))
            } finally {
                tls.close()
            }
            assertNull(lookupTlsSession("echalote.test"))
        }
    }

    @Test
    fun selfSigned_isRejected() {
        TestTlsServer("selfsigned.p12").use { server ->
            assertFailsWith<TlsCertificateError> { connect(server, "echalote.test") }
        }
    }

    @Test
    fun wrongHost_isRejected_withBadCertificateAlert() {
        TestTlsServer("wronghost.p12").use { server ->
            assertFailsWith<TlsCertificateError> { connect(server, "echalote.test") }
            val err = server.awaitError()
            assertNotNull(err, "server should see the handshake abort")
            assertTrue(err.toString().contains("bad_certificate"), "expected alert 42, server saw: $err")
        }
    }

    @Test
    fun requestedHostNotInSan_isRejected() {
        TestTlsServer("valid.p12").use { server ->
            assertFailsWith<TlsCertificateError> { connect(server, "evil.test") }
            assertFailsWith<TlsCertificateError> { connect(server, "wild.echalote.test") }
        }
    }

    @Test
    fun expired_isRejected() {
        TestTlsServer("expired.p12").use { server ->
            assertFailsWith<TlsCertificateError> { connect(server, "echalote.test") }
        }
    }

    @Test
    fun failedVerification_isNeverCached_andDropsOldSession() {
        rememberTlsSession(
            TlsResumption(
                host = "echalote.test",
                master = ByteArray(48) { 9 },
                sessionId = ByteArray(0),
                ticket = "stale-ticket".encodeToByteArray(),
                ems = true,
                expiresAtMs = Long.MAX_VALUE,
            ),
        )
        TestTlsServer("wronghost.p12").use { server ->
            assertFailsWith<TlsCertificateError> { connect(server, "echalote.test") }
        }
        assertNull(lookupTlsSession("echalote.test"))
    }

    @Test
    fun verifiedSession_resumesOnSecondConnection() {
        TestTlsServer("valid.p12").use { server ->
            val before = currentEpochMillis()
            // False Start: wrapTls returns at our Finished; the session is only cached once the
            // server Finished verifies, which a completed request guarantees.
            connect(server, "echalote.test").let { tls ->
                try {
                    assertTrue(runBlocking { httpGetOver(tls, "echalote.test") }.startsWith("HTTP/1.1 200"))
                } finally {
                    tls.close()
                }
            }
            val first = assertNotNull(lookupTlsSession("echalote.test"))
            assertTrue(first.expiresAtMs <= before + MAX_TLS_RESUME_TTL_MS + 60_000L, "resume TTL must be capped")
            val leafNotAfter = X509Certificate.parse(tlsFixture("valid.der")).notAfterMillis
            assertTrue(first.expiresAtMs <= leafNotAfter, "resume must not outlive the leaf")
            val tls = connect(server, "echalote.test")
            try {
                val res = runBlocking { httpGetOver(tls, "echalote.test") }
                assertTrue(res.startsWith("HTTP/1.1 200"), res)
            } finally {
                tls.close()
            }
            val second = lookupTlsSession("echalote.test")
            if (second != null) {
                assertTrue(second.expiresAtMs <= first.expiresAtMs, "a resumption must not extend the session")
            }
        }
    }

    private fun connectPublic(
        server: TestTlsServer,
        host: String,
        viaEchaloteObject: Boolean,
    ): ByteDuplex =
        runBlocking {
            val transport = SocketDuplex(Socket("127.0.0.1", server.port))
            try {
                if (viaEchaloteObject) Echalote.wrapTls(transport, host) else wrapTls(transport, host)
            } catch (e: Throwable) {
                transport.close()
                throw e
            }
        }

    @Test
    fun publicWrapTls_alwaysVerifies() {
        setTlsTrustAnchorsForTesting(null)
        for (viaObject in listOf(false, true)) {
            for (fixture in listOf("selfsigned.p12", "valid.p12", "wronghost.p12", "expired.p12")) {
                TestTlsServer(fixture).use { server ->
                    assertFailsWith<TlsCertificateError>("$fixture viaObject=$viaObject") {
                        connectPublic(server, "echalote.test", viaObject)
                    }
                }
            }
        }
        assertNull(lookupTlsSession("echalote.test"))
    }

    @Test
    fun publicWrapTls_acceptsTrustedChain() {
        for (viaObject in listOf(false, true)) {
            TestTlsServer("valid.p12").use { server ->
                connectPublic(server, "echalote.test", viaObject).close()
            }
            resetTlsSessionCache()
        }
    }

    @Test
    fun torLink_stillAcceptsSelfSigned_andIsNeverCached() {
        setTlsTrustAnchorsForTesting(null)
        TestTlsServer("selfsigned.p12").use { server ->
            val tls = connect(server, "echalote.test", TlsTrust.TorLink)
            try {
                val res = runBlocking { httpGetOver(tls, "echalote.test") }
                assertTrue(res.startsWith("HTTP/1.1 200"), res)
            } finally {
                tls.close()
            }
        }
        assertNull(lookupTlsSession("echalote.test"), "TorLink sessions must not be cached")
    }

    @Test
    fun torLinkDuplex_exposesLeafCertificate() {
        TestTlsServer("selfsigned.p12").use { server ->
            runBlocking {
                val transport = SocketDuplex(Socket("127.0.0.1", server.port))
                val tls = TlsClientDuplex(null, transport, TlsTrust.TorLink)
                try {
                    val leaf = tls.leafCertDer.await()
                    assertTrue(leaf.contentEquals(tlsFixture("selfsigned.der")))
                } finally {
                    tls.close()
                    transport.close()
                }
            }
        }
    }

    @Test
    fun webPkiChain_acceptsAnchoredChain_rejectsHostMismatchAndExpiry() {
        runBlocking {
            val chain = listOf(tlsFixture("valid.der"), caDer)
            verifyWebPkiChain(chain, "echalote.test")
            assertFailsWith<TlsCertificateError> { verifyWebPkiChain(chain, "other.test") }
            assertFailsWith<TlsCertificateError> { verifyWebPkiChain(listOf(tlsFixture("expired.der"), caDer), "echalote.test") }
        }
    }

    private companion object {
        const val ECDSA_SUITE = "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
    }
}
