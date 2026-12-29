package qy.android.test

import android.annotation.SuppressLint
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec

private data class DerNode(
    val tag: Int,
    val isConstructed: Boolean,
    val content: ByteArray
)

private object DerReader {
    fun parseOne(bytes: ByteArray, offset: Int = 0): Pair<DerNode, Int> {
        var pos = offset
        val b0 = bytes[pos++].toInt() and 0xFF
        val isConstructed = (b0 and 0x20) != 0
        var tag = b0 and 0x1F
        if (tag == 0x1F) {
            tag = 0
            while (true) {
                val b = bytes[pos++].toInt() and 0xFF
                tag = (tag shl 7) or (b and 0x7F)
                if ((b and 0x80) == 0) break
            }
        }
        val lenByte = bytes[pos++].toInt() and 0xFF
        val len = if ((lenByte and 0x80) == 0) {
            lenByte
        } else {
            val count = lenByte and 0x7F
            var acc = 0
            for (i in 0 until count) {
                acc = (acc shl 8) or (bytes[pos++].toInt() and 0xFF)
            }
            acc
        }
        val content = bytes.copyOfRange(pos, pos + len)
        return DerNode(tag, isConstructed, content) to (pos + len)
    }

    fun parseSeqChildren(content: ByteArray): List<DerNode> {
        val out = ArrayList<DerNode>()
        var pos = 0
        while (pos < content.size) {
            val (node, next) = parseOne(content, pos)
            out.add(node)
            pos = next
        }
        return out
    }

    fun asInt(bytes: ByteArray): Int {
        var v = 0
        for (b in bytes) v = (v shl 8) or (b.toInt() and 0xFF)
        return v
    }
}

object KeyAttestationProbe {
    private const val OID_KEY_ATTESTATION = "1.3.6.1.4.1.11129.2.1.17"

    @SuppressLint("PrivateApi")
    private fun getProp(name: String): String = runCatching {
        val cls = Class.forName("android.os.SystemProperties")
        cls.getMethod("get", String::class.java, String::class.java).invoke(null, name, "") as String
    }.getOrDefault("")

    private fun toHex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

    private fun sha256Hex(b: ByteArray): String =
        toHex(MessageDigest.getInstance("SHA-256").digest(b))

    private fun secLevelName(lvl: Int): String = when (lvl) {
        0 -> "Software(0)"
        1 -> "TEE(1)"
        2 -> "StrongBox(2)"
        else -> "Unknown($lvl)"
    }

    private fun bootStateName(st: Int): String = when (st) {
        0 -> "Verified(0)"
        1 -> "SelfSigned(1)"
        2 -> "Unverified(2)"
        3 -> "Failed(3)"
        else -> "Unknown($st)"
    }

    private fun verifyProofOfPossession(priv: PrivateKey, cert: X509Certificate, challenge: ByteArray): Pair<Boolean, String> {
        return runCatching {
            val sig = Signature.getInstance("SHA256withECDSA")
            sig.initSign(priv)
            sig.update(challenge)
            val raw = sig.sign()

            val ver = Signature.getInstance("SHA256withECDSA")
            ver.initVerify(cert.publicKey)
            ver.update(challenge)
            val ok = ver.verify(raw)
            ok to if (ok) "ok(len=${raw.size})" else "verify_false"
        }.getOrElse { false to "err:${it.javaClass.simpleName}:${it.message}" }
    }

    private fun readKeySecurityLevel(priv: PrivateKey): String {
        return runCatching {
            val kf = KeyFactory.getInstance(priv.algorithm, "AndroidKeyStore")
            val info = kf.getKeySpec(priv, KeyInfo::class.java)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                secLevelName(info.securityLevel)
            } else {
                @Suppress("DEPRECATION")
                if (info.isInsideSecureHardware) "SecureHardware" else "Software"
            }
        }.getOrElse { "err:${it.message}" }
    }

    fun run(): ProbeResult {
        val alias = "qy_attest_tmp"
        val akAlias = "qy_ak_tmp"
        val leafAlias = "qy_ak_leaf_tmp"
        val nonce = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        return try {
            runCatching { ks.deleteEntry(alias) }
            runCatching { ks.deleteEntry(akAlias) }
            runCatching { ks.deleteEntry(leafAlias) }

            val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
            val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge(nonce)
                .build()
            kpg.initialize(spec)
            val kp = kpg.generateKeyPair()

            val chain = ks.getCertificateChain(alias)?.map { it as X509Certificate }.orEmpty()
            if (chain.isEmpty()) {
                return ProbeResult("key_attestation", "tee", "KeyMint 硬件完整性与真签校验", Weather.CLOUD, "证书链为空", "")
            }

            var sigOk = true
            var sigErr = ""
            for (i in 0 until chain.size - 1) {
                runCatching { chain[i].verify(chain[i + 1].publicKey) }.onFailure {
                    sigOk = false
                    sigErr = "chain[$i] verify failed: ${it.message}"
                }
            }
            runCatching { chain.last().verify(chain.last().publicKey) }.onFailure {
                sigOk = false
                sigErr = "root self-verify failed: ${it.message}"
            }

            val (popOk, popMsg) = verifyProofOfPossession(kp.private, chain[0], nonce)
            val keyInfoSec = readKeySecurityLevel(kp.private)

            val extVal = chain[0].getExtensionValue(OID_KEY_ATTESTATION)
                ?: return ProbeResult(
                    "key_attestation", "tee", "KeyMint 硬件完整性与真签校验", Weather.CLOUD,
                    "叶子证书缺少 Attestation 扩展",
                    "chainLen=${chain.size}, pop=$popMsg, keyInfoSec=$keyInfoSec"
                )

            val (outerOctet, _) = DerReader.parseOne(extVal)
            val (kdSeq, _) = DerReader.parseOne(outerOctet.content)
            val fields = DerReader.parseSeqChildren(kdSeq.content)

            val attVer = DerReader.asInt(fields[0].content)
            val attSec = DerReader.asInt(fields[1].content)
            val kmVer = DerReader.asInt(fields[2].content)
            val kmSec = DerReader.asInt(fields[3].content)
            val challengeOk = fields[4].content.contentEquals(nonce)

            fun findRootOfTrust(authSeqBytes: ByteArray): List<DerNode>? {
                val items = DerReader.parseSeqChildren(authSeqBytes)
                val rotTag = items.firstOrNull { it.tag == 704 } ?: return null
                val (rotSeq, _) = DerReader.parseOne(rotTag.content)
                return DerReader.parseSeqChildren(rotSeq.content)
            }

            val teeRot = findRootOfTrust(fields[7].content)
            val swRot = findRootOfTrust(fields[6].content)
            val rot = teeRot ?: swRot
            val rotFromTee = teeRot != null

            val vbKeyHex = rot?.getOrNull(0)?.content?.let(::toHex) ?: ""
            val devLocked = rot?.getOrNull(1)?.content?.let { it.isNotEmpty() && it[0].toInt() != 0 }
            val vbState = rot?.getOrNull(2)?.content?.let(DerReader::asInt) ?: -1
            val vbHashHex = rot?.getOrNull(3)?.content?.let(::toHex) ?: ""
            val propDigest = getProp("ro.boot.vbmeta.digest").lowercase()
            val rootPubSha = sha256Hex(chain.last().publicKey.encoded)

            // Android 12+ PURPOSE_ATTEST_KEY + setAttestKeyAlias 硬件批签校验
            var akStatus = "skip(<API31)"
            var akAnomaly = false
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                runCatching {
                    val kpgAk = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                    kpgAk.initialize(
                        KeyGenParameterSpec.Builder(akAlias, KeyProperties.PURPOSE_ATTEST_KEY)
                            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                            .setDigests(KeyProperties.DIGEST_SHA256)
                            .setAttestationChallenge(nonce)
                            .build()
                    )
                    kpgAk.generateKeyPair()
                    val akChain = ks.getCertificateChain(akAlias)?.map { it as X509Certificate }.orEmpty()

                    val kpgLeaf = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                    kpgLeaf.initialize(
                        KeyGenParameterSpec.Builder(leafAlias, KeyProperties.PURPOSE_SIGN)
                            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                            .setDigests(KeyProperties.DIGEST_SHA256)
                            .setAttestationChallenge(nonce)
                            .setAttestKeyAlias(akAlias)
                            .build()
                    )
                    val leafKp = kpgLeaf.generateKeyPair()
                    val leafChain = ks.getCertificateChain(leafAlias)?.map { it as X509Certificate }.orEmpty()

                    if (akChain.isEmpty() || leafChain.isEmpty()) {
                        akStatus = "empty_chain"
                        if (kmVer >= 100) akAnomaly = true
                    } else {
                        leafChain[0].verify(akChain[0].publicKey)
                        val (leafPop, leafPopMsg) = verifyProofOfPossession(leafKp.private, leafChain[0], nonce)
                        akStatus = if (leafPop) "pass(chain=${leafChain.size}, pop=$leafPopMsg)"
                        else {
                            akAnomaly = true
                            "pop_fail($leafPopMsg)"
                        }
                    }
                }.onFailure { e ->
                    akStatus = "fail:${e.javaClass.simpleName}:${e.message}"
                    if (kmVer >= 100) akAnomaly = true
                }
            }

            val detail = buildString {
                appendLine("attestVer=$attVer · attestSec=${secLevelName(attSec)} · kmVer=$kmVer · kmSec=${secLevelName(kmSec)} · keyInfoSec=$keyInfoSec")
                appendLine("challengeMatch=$challengeOk · chainSigOk=$sigOk · pop=$popMsg · chainLen=${chain.size}")
                appendLine("attestKeyTest=$akStatus")
                if (sigErr.isNotEmpty()) appendLine("sigErr=$sigErr")
                appendLine("rootSubject=${chain.last().subjectX500Principal.name}")
                appendLine("rootPubKeySha256=$rootPubSha")
                appendLine("RootOfTrust(fromTee=$rotFromTee):")
                appendLine("  deviceLocked=$devLocked · verifiedBootState=${bootStateName(vbState)}")
                appendLine("  verifiedBootKey=${vbKeyHex.take(32)}${if (vbKeyHex.length > 32) "..." else ""}")
                appendLine("  verifiedBootHash=$vbHashHex")
                appendLine("  ro.boot.vbmeta.digest=$propDigest")
            }

            var rain = 0
            var cloud = 0
            if (!sigOk || !challengeOk || !popOk) rain++
            if (devLocked == false || vbState == 2 || vbState == 3) rain++
            if (akAnomaly) rain++
            if (attSec == 0 || kmSec == 0 || !rotFromTee) cloud++
            if (vbState == 1) cloud++
            if (propDigest.isNotEmpty() && vbHashHex.isNotEmpty() && propDigest != vbHashHex) {
                cloud++
            }

            val weather = when {
                rain > 0 -> Weather.RAIN
                cloud > 0 -> Weather.CLOUD
                else -> Weather.SUN
            }
            val summary = when (weather) {
                Weather.RAIN -> "硬件验证失败 (locked=$devLocked, pop=$popOk, ak=$akStatus)"
                Weather.CLOUD -> "存在软件降级或哈希差异 (${secLevelName(attSec)}, state=${bootStateName(vbState)})"
                Weather.SUN -> "${secLevelName(attSec)} · locked=$devLocked · pop=ok · attestKey=ok"
            }
            ProbeResult("key_attestation", "tee", "KeyMint 硬件完整性与真签校验", weather, summary, detail)
        } catch (e: Exception) {
            ProbeResult(
                "key_attestation", "tee", "KeyMint 硬件完整性与真签校验", Weather.CLOUD,
                "设备未返回 KeyAttestation: ${e.message}",
                e.stackTraceToString()
            )
        } finally {
            runCatching { ks.deleteEntry(alias) }
            runCatching { ks.deleteEntry(akAlias) }
            runCatching { ks.deleteEntry(leafAlias) }
        }
    }
}
