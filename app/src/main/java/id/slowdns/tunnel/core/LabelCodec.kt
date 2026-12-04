package id.slowdns.tunnel.core

import android.util.Base64
import java.io.ByteArrayOutputStream

/**
 * Encode payload uplink menjadi label-label qname DNS. Setiap label <= 63 octet.
 * Pilihan encoding = salah satu kontrol "custom" di UI.
 */
object LabelCodec {
    const val MAX_LABEL = 63

    fun encode(encoding: String, data: ByteArray): String = when (encoding.lowercase()) {
        "hex" -> data.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
        "b64url" -> Base64.encodeToString(
            data,
            Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP
        )
        else -> base32Lower(data)
    }

    /** RFC 4648 base32 lowercase tanpa padding. */
    private fun base32Lower(data: ByteArray): String {
        val alphabet = "abcdefghijklmnopqrstuvwxyz234567"
        val sb = StringBuilder()
        var buffer = 0
        var bits = 0
        for (b in data) {
            buffer = (buffer shl 8) or (b.toInt() and 0xFF)
            bits += 8
            while (bits >= 5) {
                bits -= 5
                sb.append(alphabet[(buffer shr bits) and 31])
            }
        }
        if (bits > 0) {
            sb.append(alphabet[(buffer shl (5 - bits)) and 31])
        }
        return sb.toString()
    }

    /**
     * Susun qname: label prefix (session, auth, seq) → label data (dipotong 63)
     * → label domain server.
     */
    fun toQname(
        prefixLabels: List<String>,
        encodedPayload: String,
        domainLabels: List<String>
    ): List<String> {
        val labels = ArrayList<String>(prefixLabels)
        if (encodedPayload.isNotEmpty()) {
            var i = 0
            while (i < encodedPayload.length) {
                val end = minOf(i + MAX_LABEL, encodedPayload.length)
                labels.add(encodedPayload.substring(i, end))
                i = end
            }
        }
        labels.addAll(domainLabels)
        return labels
    }

    fun domainLabels(domain: String): List<String> =
        domain.trim().trimEnd('.').lowercase().split('.').filter { it.isNotEmpty() }

    /**
     * Ekstrak byte payload dari rdata answer sesuai qtype.
     * TXT: gabungkan semua character-string. A/AAAA/NULL: rdata mentah.
     * CNAME: label sebelum domain suffix digabung sebagai byte ASCII.
     */
    fun extractPayload(type: Int, rdata: ByteArray, serverLabels: List<String>): ByteArray {
        return when (type) {
            DnsCodec.TYPE_TXT -> {
                val out = ByteArrayOutputStream()
                var i = 0
                while (i < rdata.size) {
                    val n = rdata[i].toInt() and 0xFF
                    i += 1
                    if (n == 0) continue
                    val end = minOf(i + n, rdata.size)
                    out.write(rdata, i, end - i)
                    i = end
                }
                out.toByteArray()
            }
            DnsCodec.TYPE_A, DnsCodec.TYPE_AAAA, DnsCodec.TYPE_NULL -> rdata
            DnsCodec.TYPE_CNAME -> {
                val (labels, _) = DnsCodec.decodeName(rdata, 0)
                val keep = labels.filterNot { it in serverLabels }
                val out = ByteArrayOutputStream()
                for (label in keep) out.write(label.toByteArray(Charsets.US_ASCII))
                out.toByteArray()
            }
            else -> rdata
        }
    }
}
