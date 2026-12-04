package id.slowdns.tunnel.core

import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.TimeUnit

/**
 * Proxy TCP lokal di 127.0.0.1. Setiap koneksi dapat channel id; byte dibaca
 * dari socket lalu di-frame ke tunnel, dan balasan ditulis balik ke socket.
 */
class LocalProxy(private val port: Int, private val core: TunnelCore) {

    @Volatile private var running = false
    private var serverSocket: ServerSocket? = null
    private var acceptThread: Thread? = null

    fun start() {
        running = true
        acceptThread = Thread({ acceptLoop() }, "proxy-accept").apply { start() }
    }

    fun stop() {
        running = false
        runCatching { serverSocket?.close() }
        acceptThread?.interrupt()
    }

    private fun acceptLoop() {
        try {
            serverSocket = ServerSocket(port, 8, InetAddress.getByName("127.0.0.1"))
            LogBus.log("listening 127.0.0.1:$port")
        } catch (e: Exception) {
            LogBus.log("proxy bind gagal: ${e.message}")
            running = false
            return
        }
        while (running) {
            val client = try {
                serverSocket!!.accept()
            } catch (_: Exception) {
                break
            }
            val cid = core.openChannel()
            Thread({ handle(client, cid) }, "chan-$cid").start()
            LogBus.log("channel $cid open")
        }
    }

    private fun handle(socket: Socket, cid: Int) {
        val queue = core.channelQueue(cid) ?: return
        val reader = Thread({
            val buf = ByteArray(1400)
            try {
                val ins = socket.getInputStream()
                while (running && !socket.isClosed) {
                    val n = ins.read(buf)
                    if (n < 0) break
                    if (n > 0) core.send(cid, buf.copyOf(n))
                }
            } catch (_: Exception) {
            } finally {
                core.closeChannel(cid)
                runCatching { socket.close() }
            }
        }, "read-$cid")
        reader.start()

        try {
            val outs = socket.getOutputStream()
            while (running && !socket.isClosed) {
                val chunk = queue.poll(500, TimeUnit.MILLISECONDS) ?: continue
                outs.write(chunk)
                outs.flush()
            }
        } catch (_: Exception) {
        } finally {
            reader.interrupt()
            core.closeChannel(cid)
            runCatching { socket.close() }
            LogBus.log("channel $cid closed")
        }
    }
}
