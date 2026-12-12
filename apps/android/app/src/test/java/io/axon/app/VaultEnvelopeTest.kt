package io.axon.app

import io.axon.app.security.AesGcmEnvelope
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import javax.crypto.AEADBadTagException
import javax.crypto.KeyGenerator

class VaultEnvelopeTest {
    @Test
    fun aesGcmSealAndUnsealRoundTripsAndRejectsTampering() {
        val gen = KeyGenerator.getInstance("AES")
        gen.init(256)
        val key = gen.generateKey()
        val aad = "axon-android-device-bundle-v1".toByteArray(Charsets.UTF_8)
        val plain = """{"user_id":"u1","device_id":"d1","secret":"top-secret"}""".toByteArray(Charsets.UTF_8)

        val sealed = AesGcmEnvelope.sealWithExplicitIv(key, AesGcmEnvelope.randomIv(), plain, aad)
        val unsealed = AesGcmEnvelope.unseal(key, sealed, aad)
        assertArrayEquals(plain, unsealed)

        val tampered = sealed.copyOf()
        tampered[tampered.lastIndex] = (tampered[tampered.lastIndex].toInt() xor 0xFF).toByte()
        assertThrows(AEADBadTagException::class.java) {
            AesGcmEnvelope.unseal(key, tampered, aad)
        }

        val wrongAad = "other-aad".toByteArray(Charsets.UTF_8)
        assertThrows(AEADBadTagException::class.java) {
            AesGcmEnvelope.unseal(key, sealed, wrongAad)
        }
    }
}
