package id.slowdns.tunnel.core

/** Pipe log sederhana dari service ke Activity. Tidak ada dependensi coroutine. */
object LogBus {
    @Volatile
    var listener: ((String) -> Unit)? = null

    fun log(line: String) {
        listener?.invoke(line)
    }
}
