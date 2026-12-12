package io.axon.app.security

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import io.axon.app.model.AgentStreamLine
import io.axon.app.model.AxonConnectionProfile
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

object AesGcmEnvelope {
    private const val MAGIC = 0x41585631
    private const val IV_LEN = 12
    private const val TAG_BITS = 128

    fun seal(key: SecretKey, plaintext: ByteArray, associatedData: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD(associatedData)
        val iv = cipher.iv
        require(iv.size == IV_LEN) { "unexpected GCM IV size: ${iv.size}" }
        val ciphertext = cipher.doFinal(plaintext)
        val out = ByteArray(4 + IV_LEN + ciphertext.size)
        out[0] = ((MAGIC ushr 24) and 0xFF).toByte()
        out[1] = ((MAGIC ushr 16) and 0xFF).toByte()
        out[2] = ((MAGIC ushr 8) and 0xFF).toByte()
        out[3] = (MAGIC and 0xFF).toByte()
        System.arraycopy(iv, 0, out, 4, IV_LEN)
        System.arraycopy(ciphertext, 0, out, 4 + IV_LEN, ciphertext.size)
        return out
    }

    fun sealWithExplicitIv(
        key: SecretKey,
        iv: ByteArray,
        plaintext: ByteArray,
        associatedData: ByteArray
    ): ByteArray {
        require(iv.size == IV_LEN) { "IV must be 12 bytes" }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
        cipher.updateAAD(associatedData)
        val ciphertext = cipher.doFinal(plaintext)
        val out = ByteArray(4 + IV_LEN + ciphertext.size)
        out[0] = ((MAGIC ushr 24) and 0xFF).toByte()
        out[1] = ((MAGIC ushr 16) and 0xFF).toByte()
        out[2] = ((MAGIC ushr 8) and 0xFF).toByte()
        out[3] = (MAGIC and 0xFF).toByte()
        System.arraycopy(iv, 0, out, 4, IV_LEN)
        System.arraycopy(ciphertext, 0, out, 4 + IV_LEN, ciphertext.size)
        return out
    }

    fun unseal(key: SecretKey, envelope: ByteArray, associatedData: ByteArray): ByteArray {
        require(envelope.size > 4 + IV_LEN + 16) { "sealed vault envelope too short" }
        val magic = ((envelope[0].toInt() and 0xFF) shl 24) or
            ((envelope[1].toInt() and 0xFF) shl 16) or
            ((envelope[2].toInt() and 0xFF) shl 8) or
            (envelope[3].toInt() and 0xFF)
        require(magic == MAGIC) { "invalid vault envelope magic" }
        val iv = envelope.copyOfRange(4, 4 + IV_LEN)
        val ciphertext = envelope.copyOfRange(4 + IV_LEN, envelope.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
        cipher.updateAAD(associatedData)
        return cipher.doFinal(ciphertext)
    }

    fun randomIv(): ByteArray {
        val iv = ByteArray(IV_LEN)
        SecureRandom().nextBytes(iv)
        return iv
    }
}

class KeystoreVault(context: Context) {
    private val vaultDir = File(context.filesDir, "axon_vault")
    private val deviceFile = File(vaultDir, "device_identity.sealed")
    private val userSecretFile = File(vaultDir, "user_secret.sealed")
    private val profileFile = File(vaultDir, "connection_profile.json")
    private val agentHistoryFile = File(vaultDir, "agent_history.json")

    init {
        if (!vaultDir.exists()) {
            vaultDir.mkdirs()
        }
    }

    fun dataDirPath(context: Context): String {
        val dir = File(context.filesDir, "axon_data")
        if (!dir.exists()) {
            dir.mkdirs()
        }
        return dir.absolutePath
    }

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = ks.getEntry(KEY_ALIAS, null) as? KeyStore.SecretKeyEntry
        if (existing != null) {
            return existing.secretKey
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                return generateKey(useStrongBox = true)
            } catch (_: Throwable) {
            }
        }
        return generateKey(useStrongBox = false)
    }

    private fun generateKey(useStrongBox: Boolean): SecretKey {
        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && useStrongBox) {
            builder.setIsStrongBoxBacked(true)
        }
        keyGen.init(builder.build())
        return keyGen.generateKey()
    }

    fun hasDeviceIdentity(): Boolean = deviceFile.isFile && deviceFile.length() > 32

    fun saveDeviceIdentityJson(deviceJson: String) {
        val key = getOrCreateKey()
        val sealed = AesGcmEnvelope.seal(
            key = key,
            plaintext = deviceJson.toByteArray(Charsets.UTF_8),
            associatedData = AAD_DEVICE_BUNDLE
        )
        atomicWrite(deviceFile, sealed)
    }

    fun loadDeviceIdentityJson(): String? {
        if (!deviceFile.isFile) {
            return null
        }
        val key = getOrCreateKey()
        val plain = AesGcmEnvelope.unseal(
            key = key,
            envelope = deviceFile.readBytes(),
            associatedData = AAD_DEVICE_BUNDLE
        )
        return plain.toString(Charsets.UTF_8)
    }

    fun saveUserJson(userJson: String) {
        val key = getOrCreateKey()
        val sealed = AesGcmEnvelope.seal(
            key = key,
            plaintext = userJson.toByteArray(Charsets.UTF_8),
            associatedData = AAD_USER_SECRET
        )
        atomicWrite(userSecretFile, sealed)
    }

    fun loadUserJson(): String? {
        if (!userSecretFile.isFile) {
            return null
        }
        val key = getOrCreateKey()
        val plain = AesGcmEnvelope.unseal(
            key = key,
            envelope = userSecretFile.readBytes(),
            associatedData = AAD_USER_SECRET
        )
        return plain.toString(Charsets.UTF_8)
    }

    fun readIdentityIds(): Pair<String, String>? {
        val raw = loadDeviceIdentityJson() ?: return null
        val obj = JSONObject(raw)
        val userId = obj.optString("user_id", "")
        val deviceId = obj.optString("device_id", "")
        if (userId.isEmpty() || deviceId.isEmpty()) {
            return null
        }
        return userId to deviceId
    }

    fun saveProfile(profile: AxonConnectionProfile) {
        atomicWrite(profileFile, profile.toStorageJson().toByteArray(Charsets.UTF_8))
    }

    fun loadProfile(): AxonConnectionProfile {
        if (!profileFile.isFile) {
            return AxonConnectionProfile()
        }
        return runCatching {
            AxonConnectionProfile.fromStorageJson(profileFile.readText(Charsets.UTF_8))
        }.getOrDefault(AxonConnectionProfile())
    }

    fun saveAgentTimelines(timelines: Map<String, List<AgentStreamLine>>) {
        runCatching {
            val root = JSONObject()
            timelines.forEach { (hostId, lines) ->
                val cleaned = lines.filter { it.kind != -2 }.takeLast(150)
                if (hostId.isNotBlank() && cleaned.isNotEmpty()) {
                    val arr = JSONArray()
                    cleaned.forEach { arr.put(it.toJson()) }
                    root.put(hostId, arr)
                }
            }
            atomicWrite(agentHistoryFile, root.toString().toByteArray(Charsets.UTF_8))
        }
    }

    fun loadAgentTimelines(): Map<String, List<AgentStreamLine>> {
        if (!agentHistoryFile.isFile) {
            return emptyMap()
        }
        return runCatching {
            val root = JSONObject(agentHistoryFile.readText(Charsets.UTF_8))
            val out = mutableMapOf<String, List<AgentStreamLine>>()
            val keys = root.keys()
            while (keys.hasNext()) {
                val hostId = keys.next()
                val arr = root.optJSONArray(hostId) ?: continue
                val list = mutableListOf<AgentStreamLine>()
                for (i in 0 until arr.length()) {
                    val obj = arr.optJSONObject(i) ?: continue
                    val line = AgentStreamLine.fromJson(obj)
                    if (line.kind != -2) {
                        list.add(line)
                    }
                }
                if (list.isNotEmpty()) {
                    out[hostId] = list.takeLast(150)
                }
            }
            out
        }.getOrDefault(emptyMap())
    }

    fun clearAll() {
        if (deviceFile.exists()) {
            deviceFile.delete()
        }
        if (userSecretFile.exists()) {
            userSecretFile.delete()
        }
    }

    private fun atomicWrite(target: File, data: ByteArray) {
        val tmp = File(target.parentFile, "${target.name}.tmp")
        tmp.writeBytes(data)
        if (!tmp.renameTo(target)) {
            target.writeBytes(data)
            tmp.delete()
        }
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "axon_identity_master_v1"
        private val AAD_DEVICE_BUNDLE = "axon-android-device-bundle-v1".toByteArray(Charsets.UTF_8)
        private val AAD_USER_SECRET = "axon-android-user-secret-v1".toByteArray(Charsets.UTF_8)
    }
}
