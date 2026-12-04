package id.slowdns.tunnel.core

import java.io.ByteArrayOutputStream
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * Sesi tunnel inti:
 *  - satu thread poll mengirim query UDP/DoH/DoT sesuai config
 *  - uplink: frame [cid:2][len:2][data] di-encode jadi label qname
 *  - downlink: answer payload di-parse jadi frame [cid:2][len:2][data],
 *    lalu di-dispatch ke queue channel lokal
 *
 * Qtype dan encoding dipilih dari UI; qtype custom numerik menimpa dropdown.
 */
class TunnelCore(val cfg: TunnelConfig, private val onLog: (String) -> Unit) {

    @Volatile private var running = false
    private var thread: Thread? = null
    private var transport: DnsTransport? = null

    private val sessionId = (10000..60000).random()
    private val uplink = ArrayBlockingQueue<ByteArray>(256)
    private val channels = ConcurrentHashMap<Int, ArrayBlockingQueue<ByteArray>>()
    private val nextChannel = AtomicInteger(1)
    private val downBuf = ByteArrayOutputStream()
    private var seq = 0

    fun start(): Boolean {
        transport = try {
            Transports.create(cfg)
        } catch (e: Exception) {
            onLog("transport gagal: ${e.message}")
            return false
        }
        running = true
        thread = Thread({ pollLoop() }, "dns-poll").apply { start() }
        return true
    }

    fun stop() {
        running = false
        thread?.interrupt()
        runCatching { transport?.close() }
        transport = null
        channels.values.forEach { it.clear() }
        channels.clear()
    }

    fun openChannel(): Int {
        val id = nextChannel.getAndIncrement()
        channels[id] = ArrayBlockingQueue(64)
        return id
    }

    fun closeChannel(id: Int) {
        channels.remove(id)
    }

    fun channelQueue(id: Int): ArrayBlockingQueue<ByteArray>? = channels[id]

    /** Enqueue frame uplink untuk satu koneksi lokal. */
    fun send(id: Int, data: ByteArray) {
        val frame = ByteArrayOutputStream(4 + data.size)
        frame.write((id ushr 8) and 0xFF); frame.write(id and 0xFF)
        frame.write((data.size ushr 8) and 0xFF); frame.write(data.size and 0xFF)
        frame.write(data)
        uplink.offer(frame.toByteArray())
    }

    private fun pollLoop() {
        val serverLabels = LabelCodec.domainLabels(cfg.normalizedDomain())
        val qtype = cfg.effectiveQtype()
        hello(qtype, serverLabels)

        while (running) {
            try {
                val payload = uplink.poll(cfg.pollMs.toLong(), TimeUnit.MILLISECONDS)
                val labels = if (payload != null) {
                    seq++
                    val prefix = listOf("c$sessionId", "q$seq")
                    LabelCodec.toQname(
                        prefix,
                        LabelCodec.encode(cfg.encoding, payload),
                        serverLabels
                    )
                } else {
                    LabelCodec.toQname(listOf("c$sessionId"), "", serverLabels)
                }
                val req = DnsCodec.buildQuery(sessionId and 0xFFFF, labels, qtype)
                val resp = transport?.query(req)
                if (resp != null) handleAnswers(resp, qtype, serverLabels)
            } catch (_: InterruptedException) {
                break
            } catch (e: Exception) {
                onLog("poll error: ${e.message}")
                Thread.sleep(500)
            }
        }
    }

    private fun hello(qtype: Int, serverLabels: List<String>) {
        val prefix = mutableListOf("c$sessionId")
        if (cfg.user.isNotBlank()) {
            prefix.add("u" + LabelCodec.encode("base32", cfg.user.toByteArray(Charsets.UTF_8)))
        }
        if (cfg.pass.isNotBlank()) {
            prefix.add("p" + LabelCodec.encode("base32", cfg.pass.toByteArray(Charsets.UTF_8)))
        }
        val req = DnsCodec.buildQuery(
            sessionId and 0xFFFF,
            LabelCodec.toQname(prefix, "", serverLabels),
            qtype
        )
        transport?.query(req)
        onLog("hello sent | session=$sessionId qtype=$qtype resolver=${cfg.resolverMode}:${cfg.resolver}")
    }

    private fun handleAnswers(resp: ByteArray, qtype: Int, serverLabels: List<String>) {
        for (answer in DnsCodec.parseAnswers(resp)) {
            val bytes = LabelCodec.extractPayload(answer.type, answer.rdata, serverLabels)
            if (bytes.isEmpty()) continue
            synchronized(downBuf) {
                downBuf.write(bytes)
                dispatch()
            }
        }
    }

    /** Frame downlink: [cid:2][len:2][data]. Sisa yang belum lengkap ditahan. */
    private fun dispatch() {
        val data = downBuf.toByteArray()
        downBuf.reset()
        var pos = 0
        while (pos + 4 <= data.size) {
            val cid = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
            val len = ((data[pos + 2].toInt() and 0xFF) shl 8) or (data[pos + 3].toInt() and 0xFF)
            val end = pos + 4 + len
            if (end > data.size) break
            val queue = channels[cid]
            if (queue != null && len > 0) {
                queue.offer(data.copyOfRange(pos + 4, end))
            }
            pos = end
        }
        if (pos < data.size) downBuf.write(data, pos, data.size - pos)
    }
}
