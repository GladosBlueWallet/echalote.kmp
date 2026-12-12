package io.bluewallet.echalote

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/**
 * [platformEcdsaVerify] against RFC 6979 A.2.5/A.2.6 and a small Wycheproof subset. Platforms without an
 * ECDSA provider (linuxX64) must return null, which the TLS client treats as a failure.
 */
class EcdsaVerifyTest {
    private class Case(
        val id: Int,
        val comment: String,
        val msg: String,
        val sig: String,
        val valid: Boolean,
    )

    private fun verify(
        key: EcPublicKey,
        hashBits: Int,
        message: ByteArray,
        signature: ByteArray,
    ): Boolean? = platformEcdsaVerify(key.curve, key.point, hashBits, message, signature)

    /** [got] must equal [want] where the platform has ECDSA, and be null (fail closed) where it has none. */
    private fun expect(
        want: Boolean,
        got: Boolean?,
        label: String,
    ) {
        if (platformHasEcdsa) assertEquals(want, got, label) else assertNull(got, label)
    }

    @Test
    fun rfc6979_p256Sha256_sample() {
        val key = EcPublicKey(EcCurve.P256, hexToBytes("04" + RFC_P256_UX + RFC_P256_UY))
        val sig = derSignature(RFC_P256_R, RFC_P256_S)
        expect(true, verify(key, 256, "sample".encodeToByteArray(), sig), "valid")
        expect(false, verify(key, 256, "samplf".encodeToByteArray(), sig), "other message")
        expect(false, verify(key, 384, "sample".encodeToByteArray(), sig), "other hash")
    }

    @Test
    fun rfc6979_p384Sha384_sample() {
        val key = EcPublicKey(EcCurve.P384, hexToBytes("04" + RFC_P384_UX + RFC_P384_UY))
        val sig = derSignature(RFC_P384_R, RFC_P384_S)
        expect(true, verify(key, 384, "sample".encodeToByteArray(), sig), "valid")
        expect(false, verify(key, 384, "samplf".encodeToByteArray(), sig), "other message")
    }

    @Test
    fun wycheproof_p256Sha256() {
        val key = EcPublicKey(EcCurve.P256, hexToBytes(WYCHEPROOF_P256_KEY))
        for (c in WYCHEPROOF_P256) expect(c.valid, verify(key, 256, hexToBytes(c.msg), hexToBytes(c.sig)), "tc${c.id} ${c.comment}")
    }

    @Test
    fun wycheproof_p384Sha384() {
        val key = EcPublicKey(EcCurve.P384, hexToBytes(WYCHEPROOF_P384_KEY))
        for (c in WYCHEPROOF_P384) expect(c.valid, verify(key, 384, hexToBytes(c.msg), hexToBytes(c.sig)), "tc${c.id} ${c.comment}")
    }

    @Test
    fun ecPublicKey_readsP256AndP384_andIgnoresRsa() {
        val leaf = X509Certificate.parse(readTestFixture("medusa/leaf.der")).ecPublicKey()!!
        assertEquals(EcCurve.P256, leaf.curve)
        assertEquals(65, leaf.point.size)
        val ye2 = X509Certificate.parse(readTestFixture("medusa/ye2.der")).ecPublicKey()!!
        assertEquals(EcCurve.P384, ye2.curve)
        assertEquals(97, ye2.point.size)
        assertNull(X509Certificate.parse(TlsTestCerts.VALID_LEAF).ecPublicKey())
    }

    private fun derSignature(
        r: String,
        s: String,
    ): ByteArray {
        fun int(hex: String): ByteArray {
            val v = hexToBytes(hex)
            val body = if (v[0].toInt() and 0x80 != 0) byteArrayOf(0) + v else v
            return byteArrayOf(0x02, body.size.toByte()) + body
        }
        val content = int(r) + int(s)
        return byteArrayOf(0x30, content.size.toByte()) + content
    }

    private companion object {
        // RFC 6979 A.2.5 (P-256) and A.2.6 (P-384), message "sample".
        const val RFC_P256_UX = "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6"
        const val RFC_P256_UY = "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299"
        const val RFC_P256_R = "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"
        const val RFC_P256_S = "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8"
        const val RFC_P384_UX = "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13"
        const val RFC_P384_UY = "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720"
        const val RFC_P384_R = "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46"
        const val RFC_P384_S = "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8"

        // Wycheproof testvectors_v1 ecdsa_secp256r1_sha256_test.json / ecdsa_secp384r1_sha384_test.json, group 1,
        // one case per flag (tcId, comment, msg, sig, valid). Left out: BER/legacy encodings and tc23 (zeros appended
        // inside the sequence), which parsers may accept or reject without affecting what the signature proves.
        const val WYCHEPROOF_P256_KEY = "042927b10512bae3eddcfe467828128bad2903269919f7086069c8c4df6c732838c7787964eaac00e5921fb1498a60f4606766b3d9685001558d1a974e7341513e"
        val WYCHEPROOF_P256 =
            listOf(
                Case(5, "signature malleability", "313233343030", "304402202ba3a8be6b94d5ec80a6d9d1190a436effe50d85a1eee859b8cc6af9bd5c2e1802204cd60b855d442f5b3c7b11eb6c4e0ae7525fe710fab9aa7c77a67f79e6fadd76", true),
                Case(10, "length of sequence [r, s] uses 70 instead of 69", "313233343030", "304602202ba3a8be6b94d5ec80a6d9d1190a436effe50d85a1eee859b8cc6af9bd5c2e18022100b329f479a2bbd0a5c384ee1493b1f5186a87139cac5df4087c134b49156847db", false),
                Case(152, "replaced r by r + n", "313233343030", "30460221012ba3a8bd6b94d5ed80a6d9d1190a436ebccc0833490686deac8635bcb9bf5369022100b329f479a2bbd0a5c384ee1493b1f5186a87139cac5df4087c134b49156847db", false),
                Case(155, "replaced r by -r", "313233343030", "30450220d45c5741946b2a137f59262ee6f5bc91001af27a5e1117a64733950642a3d1e8022100b329f479a2bbd0a5c384ee1493b1f5186a87139cac5df4087c134b49156847db", false),
                Case(158, "replaced r by r + 2**256", "313233343030", "30460221012ba3a8be6b94d5ec80a6d9d1190a436effe50d85a1eee859b8cc6af9bd5c2e18022100b329f479a2bbd0a5c384ee1493b1f5186a87139cac5df4087c134b49156847db", false),
                Case(168, "Signature with special case values r=0 and s=0", "313233343030", "3006020100020100", false),
                Case(232, "Signature encoding contains incorrect types: r=0, s=0.25", "313233343030", "3008020100090380fe01", false),
                Case(295, "Edge case for Shamir multiplication", "3639383139", "3044022064a1aab5000d0e804f3e2fc02bdee9be8ff312334e2ba16d11547c97711c898e02206af015971cc30be6d1a206d4e013e0997772a2f91d73286ffd683b9bb2cf4f1b", true),
                Case(296, "special case hash", "343236343739373234", "3044022016aea964a2f6506d6f78c81c91fc7e8bded7d397738448de1e19a0ec580bf2660220252cd762130c6667cfe8b7bc47d27d78391e8e80c578d1cd38c3ff033be928e9", true),
            )
        const val WYCHEPROOF_P384_KEY = "042da57dda1089276a543f9ffdac0bff0d976cad71eb7280e7d9bfd9fee4bdb2f20f47ff888274389772d98cc5752138aa4b6d054d69dcf3e25ec49df870715e34883b1836197d76f8ad962e78f6571bbc7407b0d6091f9e4d88f014274406174f"
        val WYCHEPROOF_P384 =
            listOf(
                Case(5, "signature malleability", "313233343030", "3064023012b30abef6b5476fe6b612ae557c0425661e26b44b1bfe19daf2ca28e3113083ba8e4ae4cc45a0320abd3394f1c548d702301840da9fc1d2f8f8900cf485d5413b8c2574ee3a8d4ca03995ca30240e09513805bf6209b58ac7aa9cff54eecd82b9f1", true),
                Case(10, "length of sequence [r, s] uses 102 instead of 101", "313233343030", "3066023012b30abef6b5476fe6b612ae557c0425661e26b44b1bfe19daf2ca28e3113083ba8e4ae4cc45a0320abd3394f1c548d7023100e7bf25603e2d07076ff30b7a2abec473da8b11c572b35fc631991d5de62ddca7525aaba89325dfd04fecc47bff426f82", false),
                Case(152, "replaced r by r + n", "313233343030", "306602310112b30abef6b5476fe6b612ae557c0425661e26b44b1bfe19a25617aad7485e6312a8589714f647acf7a94cffbe8a724a023100e7bf25603e2d07076ff30b7a2abec473da8b11c572b35fc631991d5de62ddca7525aaba89325dfd04fecc47bff426f82", false),
                Case(155, "replaced r by -r", "313233343030", "30650230ed4cf541094ab8901949ed51aa83fbda99e1d94bb4e401e6250d35d71ceecf7c4571b51b33ba5fcdf542cc6b0e3ab729023100e7bf25603e2d07076ff30b7a2abec473da8b11c572b35fc631991d5de62ddca7525aaba89325dfd04fecc47bff426f82", false),
                Case(158, "replaced r by r + 2**384", "313233343030", "306602310112b30abef6b5476fe6b612ae557c0425661e26b44b1bfe19daf2ca28e3113083ba8e4ae4cc45a0320abd3394f1c548d7023100e7bf25603e2d07076ff30b7a2abec473da8b11c572b35fc631991d5de62ddca7525aaba89325dfd04fecc47bff426f82", false),
                Case(168, "Signature with special case values r=0 and s=0", "313233343030", "3006020100020100", false),
                Case(232, "Signature encoding contains incorrect types: r=0, s=0.25", "313233343030", "3008020100090380fe01", false),
                Case(295, "Edge case for Shamir multiplication", "3133323237", "3066023100ac042e13ab83394692019170707bc21dd3d7b8d233d11b651757085bdd5767eabbb85322984f14437335de0cdf565684023100bd770d3ee4beadbabe7ca46e8c4702783435228d46e2dd360e322fe61c86926fa49c8116ec940f72ac8c30d9beb3e12f", true),
                Case(296, "special case hash", "31373530353531383135", "3066023100d3298a0193c4316b34e3833ff764a82cff4ef57b5dd79ed6237b51ff76ceab13bf92131f41030515b7e012d2ba857830023100bfc7518d2ad20ed5f58f3be79720f1866f7a23b3bd1bf913d3916819d008497a071046311d3c2fd05fc284c964a39617", true),
            )
    }
}
