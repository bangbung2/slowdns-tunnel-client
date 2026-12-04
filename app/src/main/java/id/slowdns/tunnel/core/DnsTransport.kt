package id.slowdns.tunnel.core

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Tiga jalur pengiriman query DNS: UDP/53, DoH (HTTPS POST wire-format),
 * DoT (TLS, length-prefixed RFC1035). Dipilih dari UI — resolver bisa custom.
 */
interface DnsTransport {
    fun query(request: ByteArray): ByteArray?
    fun close()
}

class UdpTransport(host: String, port: Int, timeoutMs: Int) : DnsTransport {
    private val socket = DatagramSocket()
    private val addr = InetAddress.getByName(host)
    private val targetPort = port

    init {
        socket.soTimeout = timeoutMs
    }

    override fun query(request: ByteArray): ByteArray? = try {
        socket.send(DatagramPacket(request, request.size, addr, targetPort))
        val buf = ByteArray(4096)
        val pkt = DatagramPacket(buf, buf.size)
        socket.receive(pkt)
        buf.copyOfRange(0, pkt.length)
    } catch (_: Exception) {
        null
    }

    override fun close() = socket.close()
}

class DohTransport(private val url: String, private val timeoutMs: Int) : DnsTransport {
    override fun query(request: ByteArray): ByteArray? {
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(url).openConnection() as HttpURLConnection)
            conn.requestMethod = "POST"
            conn.connectTimeout = timeoutMs
            conn.readTimeout = timeoutMs
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/dns-message")
            conn.setRequestProperty("Accept", "application/dns-message")
            conn.outputStream.use { it.write(request) }
            if (conn.responseCode != HttpURLConnection.HTTP_OK) return null
            conn.inputStream.use { it.readBytes() }
        } catch (_: Exception) {
            null
        } finally {
            conn?.disconnect()
        }
    }

    override fun close() = Unit
}

class DotTransport(private val host: String, private val port: Int, private val timeoutMs: Int) : DnsTransport {
    private var socket: SSLSocket? = null
    private val lock = Any()

    private fun ensure(): SSLSocket? = synchronized(lock) {
        socket?.takeIf { it.isConnected && !it.isClosed }?.let { return it }
        socket = try {
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            val s = factory.createSocket(host, port) as SSLSocket
            s.sslParameters.protocols = arrayOf("TLSv1.2", "TLSv1.3")
            s.soTimeout = timeoutMs
            s.startHandshake()
            s
        } catch (_: Exception) {
            null
        }
        socket
    }

    override fun query(request: ByteArray): ByteArray? = synchronized(lock) {
        val s = ensure() ?: return null
        return try {
            val out = s.outputStream
            out.write((request.size ushr 8) and 0xFF)
            out.write(request.size and 0xFF)
            out.write(request)
            out.flush()

            val ins = s.inputStream
            val hi = ins.read(); val lo = ins.read()
            if (hi < 0 || lo < 0) throw java.io.IOException("eof")
            val len = (hi shl 8) or lo
            val buf = ByteArray(len)
            var read = 0
            while (read < len) {
                val n = ins.read(buf, read, len - read)
                if (n < 0) throw java.io.IOException("eof")
                read += n
            }
            buf
        } catch (_: Exception) {
            runCatching { s.close() }
            socket = null
            null
        }
    }

    override fun close() = synchronized(lock) {
        runCatching { socket?.close() }
        socket = null
    }
}

object Transports {
    fun create(cfg: TunnelConfig): DnsTransport {
        val timeout = cfg.pollMs.coerceAtLeast(300)
        return when (cfg.resolverMode.uppercase()) {
            "DOH" -> DohTransport(cfg.resolver.trim(), timeout)
            "DOT" -> {
                val (host, port) = splitHostPort(cfg.resolver, 853)
                DotTransport(host, port, timeout)
            }
            else -> {
                val (host, port) = splitHostPort(cfg.resolver, 53)
                UdpTransport(host, port, timeout)
            }
        }
    }

    fun splitHostPort(spec: String, defaultPort: Int): Pair<String, Int> {
        val s = spec.trim()
        val idx = s.lastIndexOf(':')
        if (idx <= 0) return s to defaultPort
        val host = s.substring(0, idx)
        val port = s.substring(idx + 1).toIntOrNull() ?: defaultPort
        return host to port
    }
}
