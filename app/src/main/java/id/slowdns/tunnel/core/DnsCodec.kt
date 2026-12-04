package id.slowdns.tunnel.core

import java.io.ByteArrayOutputStream

/**
 * Builder/parser wire-format DNS (RFC 1035), cukup untuk query 1 question dan
 * parse answer section. Tidak butuh library eksternal.
 */
object DnsCodec {
    const val TYPE_A: Int = 1
    const val TYPE_CNAME: Int = 5
    const val TYPE_TXT: Int = 16
    const val TYPE_NULL: Int = 10
    const val TYPE_AAAA: Int = 28
    const val CLASS_IN: Int = 1

    data class Answer(val type: Int, val rdata: ByteArray)

    /** Bangun query standar: flag 0x0100, QDCOUNT=1, qclass IN. */
    fun buildQuery(id: Int, qnameLabels: List<String>, qtype: Int): ByteArray {
        val out = ByteArrayOutputStream(512)
        // Header
        out.write((id ushr 8) and 0xFF); out.write(id and 0xFF)
        out.write(0x01); out.write(0x00)      // flags: recursion desired
        out.write(0x00); out.write(0x01)      // QDCOUNT
        out.write(0x00); out.write(0x00)      // ANCOUNT
        out.write(0x00); out.write(0x00)      // NSCOUNT
        out.write(0x00); out.write(0x00)      // ARCOUNT
        // Question name
        for (label in qnameLabels) {
            val raw = label.toByteArray(Charsets.US_ASCII)
            val chunked = if (raw.size > 63) splitLabel(raw) else listOf(raw)
            for (part in chunked) {
                out.write(part.size)
                out.write(part)
            }
        }
        out.write(0x00)
        out.write((qtype ushr 8) and 0xFF); out.write(qtype and 0xFF)
        out.write(0x00); out.write(CLASS_IN)
        return out.toByteArray()
    }

    private fun splitLabel(raw: ByteArray): List<ByteArray> {
        val parts = ArrayList<ByteArray>()
        var i = 0
        while (i < raw.size) {
            val end = minOf(i + 63, raw.size)
            parts.add(raw.copyOfRange(i, end))
            i = end
        }
        return parts
    }

    /** Decode nama domain pada offset `pos`; dukung pointer kompresi (0xC0). */
    fun decodeName(msg: ByteArray, pos: Int): Pair<List<String>, Int> {
        val labels = ArrayList<String>()
        var p = pos
        var nextAfterJump = -1
        var jumps = 0
        while (true) {
            if (p >= msg.size) break
            val len = msg[p].toInt() and 0xFF
            if (len == 0) {
                p += 1
                break
            }
            if ((len and 0xC0) == 0xC0) {
                if (p + 1 >= msg.size) break
                val ptr = ((len and 0x3F) shl 8) or (msg[p + 1].toInt() and 0xFF)
                if (nextAfterJump < 0) nextAfterJump = p + 2
                p = ptr
                if (++jumps > 20) break
                continue
            }
            val end = p + 1 + len
            if (end > msg.size) break
            labels.add(String(msg.copyOfRange(p + 1, end), Charsets.US_ASCII))
            p = end
        }
        return labels to (if (nextAfterJump >= 0) nextAfterJump else p)
    }

    /** Parse seluruh answer section; question section dilewati. */
    fun parseAnswers(msg: ByteArray): List<Answer> {
        if (msg.size < 12) return emptyList()
        val qd = ((msg[4].toInt() and 0xFF) shl 8) or (msg[5].toInt() and 0xFF)
        val an = ((msg[6].toInt() and 0xFF) shl 8) or (msg[7].toInt() and 0xFF)
        var pos = 12
        repeat(qd) {
            val (_, after) = decodeName(msg, pos)
            pos = after + 4
        }
        val answers = ArrayList<Answer>()
        repeat(an) {
            val (_, after) = decodeName(msg, pos)
            pos = after
            if (pos + 10 > msg.size) return answers
            val type = ((msg[pos].toInt() and 0xFF) shl 8) or (msg[pos + 1].toInt() and 0xFF)
            val rdlen = ((msg[pos + 8].toInt() and 0xFF) shl 8) or (msg[pos + 9].toInt() and 0xFF)
            pos += 10
            if (pos + rdlen > msg.size) return answers
            answers.add(Answer(type, msg.copyOfRange(pos, pos + rdlen)))
            pos += rdlen
        }
        return answers
    }
}
