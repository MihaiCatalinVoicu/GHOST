package org.ghost.crypto.bridge

/** The exact byte snapshot accepted by ADR-75/B's native verifier. */
class ChannelExclusionSnapshot private constructor(
    private val canonicalBytes: ByteArray,
    private val scope: ByteArray,
    private val signer: ByteArray,
    private val id: ByteArray,
    private val versionBytes: ByteArray,
    private val hash: ByteArray,
    val entries: List<Entry>,
) : AutoCloseable {
    class Entry internal constructor(private val pseudonym: ByteArray, private val postId: ByteArray?) {
        val author: ByteArray get() = pseudonym.copyOf()
        val operation: ByteArray? get() = postId?.copyOf()

        internal fun clear() {
            pseudonym.fill(0)
            postId?.fill(0)
        }
    }

    val channelId: ByteArray get() = scope.copyOf()
    val publisher: ByteArray get() = signer.copyOf()
    val listId: ByteArray get() = id.copyOf()
    val version: ByteArray get() = versionBytes.copyOf()
    val packageHash: ByteArray get() = hash.copyOf()
    val signedPackage: ByteArray get() = canonicalBytes.copyOf()

    override fun close() {
        canonicalBytes.fill(0)
        scope.fill(0)
        signer.fill(0)
        id.fill(0)
        versionBytes.fill(0)
        hash.fill(0)
        entries.forEach(Entry::clear)
    }

    internal companion object {
        const val MAX_PACKAGE_BYTES = 1_048_576
        private const val HEADER_BYTES = 123
        private const val SIGNATURE_BYTES = 64

        /** Decode the entry boundaries from the same immutable bytes the native verifier examined. */
        fun verified(
            canonicalBytes: ByteArray,
            channel: ByteArray,
            publisher: ByteArray,
            metadata: ByteArray,
        ): ChannelExclusionSnapshot {
            check(metadata.size == 59 && metadata[0] == 1.toByte()) { "invalid exclusion verification record" }
            val count = ((metadata[25].toInt() and 0xff) shl 8) or (metadata[26].toInt() and 0xff)
            check(count <= 4096) { "invalid exclusion entry count" }
            val entries = ArrayList<Entry>(count)
            var offset = HEADER_BYTES
            val end = canonicalBytes.size - SIGNATURE_BYTES
            repeat(count) {
                check(offset + 33 <= end) { "invalid exclusion entry frame" }
                val kind = canonicalBytes[offset].toInt()
                val author = canonicalBytes.copyOfRange(offset + 1, offset + 33)
                offset += 33
                val operation = when (kind) {
                    1 -> null
                    2 -> {
                        check(offset + 16 <= end) { "invalid exclusion post frame" }
                        canonicalBytes.copyOfRange(offset, offset + 16).also { offset += 16 }
                    }
                    else -> error("invalid exclusion entry kind")
                }
                entries += Entry(author, operation)
            }
            check(offset == end) { "invalid exclusion entry boundary" }
            return ChannelExclusionSnapshot(
                canonicalBytes, channel, publisher, metadata.copyOfRange(9, 25), metadata.copyOfRange(1, 9),
                metadata.copyOfRange(27, 59), java.util.Collections.unmodifiableList(entries),
            )
        }
    }
}
