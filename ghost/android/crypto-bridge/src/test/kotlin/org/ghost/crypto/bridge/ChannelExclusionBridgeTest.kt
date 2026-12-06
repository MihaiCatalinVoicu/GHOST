package org.ghost.crypto.bridge

import java.nio.ByteBuffer
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assume.assumeTrue
import org.junit.Test

class ChannelExclusionBridgeTest {
    @Test
    fun nativeVerifierBindingAndMetadataApplyToTheSameImmutablePackage() {
        assumeTrue("Set -Dghost.dm.native to the candidate host library", MlsNative.isAvailable())
        val author = ByteArray(32) { 0x31 }
        val operation = ByteArray(16) { 0x41 }
        val entries = byteArrayOf(1) + author + byteArrayOf(2) + author + operation
        val signed = signedPackage(entries, 2)
        val exact = signed.bytes.copyOf()
        val result = ChannelCrypto.verifyExclusion(signed.bytes, channel, signed.issuer)
        assertEquals(MlsCode.OK, result.code)
        val verified = checkNotNull(result.valueOrNull())
        verified.use { snapshot ->
            signed.bytes.fill(0)
            assertArrayEquals(exact, snapshot.signedPackage)
            assertArrayEquals(channel, snapshot.channelId)
            assertArrayEquals(signed.issuer, snapshot.publisher)
            assertArrayEquals(listId, snapshot.listId)
            assertEquals(ULong.MAX_VALUE, ByteBuffer.wrap(snapshot.version).long.toULong())
            assertArrayEquals(sha256(exact), snapshot.packageHash)
            assertEquals(2, snapshot.entries.size)
            assertArrayEquals(author, snapshot.entries[0].author)
            assertEquals(null, snapshot.entries[0].operation)
            assertArrayEquals(operation, snapshot.entries[1].operation)
        }
        assertArrayEquals(ByteArray(exact.size), verified.signedPackage)
        assertEquals(MlsCode.BAD_SIGNATURE, ChannelCrypto.verifyExclusion(exact, ByteArray(32) { 7 }, signed.issuer).code)
        assertEquals(MlsCode.BAD_SIGNATURE, ChannelCrypto.verifyExclusion(exact, channel, ByteArray(32) { 7 }).code)
        exact[exact.lastIndex] = (exact.last().toInt() xor 1).toByte()
        assertEquals(MlsCode.BAD_SIGNATURE, ChannelCrypto.verifyExclusion(exact, channel, signed.issuer).code)
    }

    @Test
    fun nativeVerifierAllowsASignedEmptySnapshotAndRejectsOversizeOrTruncatedInput() {
        assumeTrue("Set -Dghost.dm.native to the candidate host library", MlsNative.isAvailable())
        val signed = signedPackage(ByteArray(0), 0)
        assertEquals(187, signed.bytes.size)
        checkNotNull(ChannelCrypto.verifyExclusion(signed.bytes, channel, signed.issuer).valueOrNull()).use {
            assertEquals(0, it.entries.size)
        }
        assertEquals(MlsCode.NON_CANONICAL, ChannelCrypto.verifyExclusion(signed.bytes.copyOf(186), channel, signed.issuer).code)
        assertEquals(MlsCode.NO_FIT, ChannelCrypto.verifyExclusion(ByteArray(1_048_577), channel, signed.issuer).code)
    }

    private class Signed(val issuer: ByteArray, val bytes: ByteArray)

    private fun signedPackage(entries: ByteArray, count: Int): Signed {
        val key = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val issuer = key.public.encoded.takeLast(32).toByteArray()
        val header = ByteBuffer.allocate(123).put(1).put(issuer).put(listId).put(channel)
            .putLong(-1L).putShort(count.toShort()).put(sha256(entries)).array()
        val body = header + entries
        val signature = Signature.getInstance("Ed25519").apply {
            initSign(key.private)
            update("ghost/v1/ch/exclusion-list".toByteArray(Charsets.US_ASCII))
            update(body)
        }.sign()
        return Signed(issuer, body + signature)
    }

    private fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

    private val channel = ByteArray(32) { 0x11 }
    private val listId = ByteArray(16) { 0x21 }
}
