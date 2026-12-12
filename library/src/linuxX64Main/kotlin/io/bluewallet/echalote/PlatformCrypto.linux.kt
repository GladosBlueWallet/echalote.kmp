package io.bluewallet.echalote

internal actual fun platformRsaPublicOp(
    signature: ByteArray,
    exponent: ByteArray,
    modulus: ByteArray,
    outLen: Int,
): ByteArray? = null

internal actual fun platformP256Ecdh(peerUncompressed: ByteArray): Pair<ByteArray, ByteArray>? = null

/** No ECDSA provider on linuxX64: ECDSA servers fail closed, like WebPKI chains do here. */
internal actual fun platformEcdsaVerify(
    curve: EcCurve,
    point: ByteArray,
    hashBits: Int,
    message: ByteArray,
    signatureDer: ByteArray,
): Boolean? = null
