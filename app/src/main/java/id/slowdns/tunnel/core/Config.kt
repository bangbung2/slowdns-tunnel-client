package id.slowdns.tunnel.core

/**
 * Konfigurasi satu sesi tunnel. Semua field bisa diisi dari UI; tidak ada default
 * yang dikunci ke satu provider.
 */
data class TunnelConfig(
    var serverDomain: String = "tunnel.example.com",
    /** UDP | DOH | DOT */
    var resolverMode: String = "UDP",
    /** UDP: host:port, DOT: host:port, DOH: https://host/path */
    var resolver: String = "1.1.1.1:53",
    /** qtype dari dropdown */
    var qtype: Int = 16,
    /** 0 = pakai dropdown; 1..65535 menimpa (qtype custom) */
    var customQtype: Int = 0,
    /** base32 | hex | b64url — encoding label qname uplink */
    var encoding: String = "base32",
    var localPort: Int = 1080,
    var pollMs: Int = 800,
    var user: String = "",
    var pass: String = ""
) {
    fun effectiveQtype(): Int = if (customQtype in 1..65535) customQtype else qtype

    fun normalizedDomain(): String =
        serverDomain.trim().trimEnd('.').lowercase()
}
