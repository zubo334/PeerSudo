package dev.peersudo.approver

class CborException(message: String) : Exception(message)

/** A tagged item, such as COSE_Sign1 (tag 18). */
class Tagged(val tag: Long, val value: Any)

/**
 * The CBOR subset PeerSudo uses (RFC 8949): definite lengths and shortest-form
 * integers, as deterministic encoding requires. Map keys are integers.
 */
class CborWriter {
    private var buf = ByteArray(64)
    private var size = 0

    private fun put(b: Int) {
        if (size == buf.size) buf = buf.copyOf(buf.size * 2)
        buf[size++] = b.toByte()
    }

    private fun head(major: Int, value: Long) {
        val (info, bytes) = when {
            value < 24 -> value.toInt() to 0
            value < 0x100 -> 24 to 1
            value < 0x10000 -> 25 to 2
            value < 0x100000000 -> 26 to 4
            else -> 27 to 8
        }
        put((major shl 5) or info)
        for (i in bytes - 1 downTo 0) put(((value ushr (8 * i)) and 0xff).toInt())
    }

    fun int(v: Long) = apply { if (v >= 0) head(0, v) else head(1, -1 - v) }

    fun bytes(b: ByteArray) = apply {
        head(2, b.size.toLong())
        b.forEach { put(it.toInt()) }
    }

    fun text(s: String) = apply {
        val b = s.encodeToByteArray()
        head(3, b.size.toLong())
        b.forEach { put(it.toInt()) }
    }

    fun array(n: Int) = apply { head(4, n.toLong()) }
    fun map(n: Int) = apply { head(5, n.toLong()) }
    fun tag(t: Long) = apply { head(6, t) }
    fun toByteArray(): ByteArray = buf.copyOf(size)
}

/**
 * Decodes one item into Long, ByteArray, String, List, Map<Long, Any>, Tagged
 * or Boolean, rejecting trailing bytes, indefinite lengths, duplicate keys and
 * deep nesting.
 */
fun cborDecode(bytes: ByteArray): Any {
    val reader = CborReader(bytes)
    val value = reader.read(depth = 0)
    if (reader.pos != bytes.size) throw CborException("trailing bytes")
    return value
}

private class CborReader(private val b: ByteArray) {
    var pos = 0

    private fun u8(): Long {
        if (pos >= b.size) throw CborException("truncated")
        return (b[pos++].toInt() and 0xff).toLong()
    }

    private fun take(n: Long): ByteArray {
        if (n < 0 || n > b.size - pos) throw CborException("truncated")
        return b.copyOfRange(pos, pos + n.toInt()).also { pos += n.toInt() }
    }

    private fun bigEndian(n: Int): Long = (0 until n).fold(0L) { acc, _ -> (acc shl 8) or u8() }

    private fun argument(info: Int): Long = when (info) {
        in 0..23 -> info.toLong()
        24 -> bigEndian(1)
        25 -> bigEndian(2)
        26 -> bigEndian(4)
        27 -> bigEndian(8).also { if (it < 0) throw CborException("integer too large") }
        else -> throw CborException("indefinite lengths are not used")
    }

    fun read(depth: Int): Any {
        if (depth > 16) throw CborException("nested too deeply")
        val initial = u8().toInt()
        when (initial) {
            0xf4 -> return false
            0xf5 -> return true
        }
        val arg = argument(initial and 31)
        return when (initial ushr 5) {
            0 -> arg
            1 -> -1 - arg
            2 -> take(arg)
            3 -> try {
                take(arg).decodeToString(throwOnInvalidSequence = true)
            } catch (e: CharacterCodingException) {
                throw CborException("invalid UTF-8")
            }
            4 -> {
                if (arg > b.size - pos) throw CborException("truncated")
                List(arg.toInt()) { read(depth + 1) }
            }
            5 -> {
                if (arg > b.size - pos) throw CborException("truncated")
                val map = LinkedHashMap<Long, Any>()
                repeat(arg.toInt()) {
                    val key = read(depth + 1) as? Long ?: throw CborException("map keys must be integers")
                    if (map.put(key, read(depth + 1)) != null) throw CborException("duplicate key $key")
                }
                map
            }
            6 -> Tagged(arg, read(depth + 1))
            else -> throw CborException("unsupported CBOR type")
        }
    }
}
