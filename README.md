# SlowDNS Tunnel Client (Android)

Klien Android DNS-tunnel ringan: traffic TCP lokal di-encode ke query DNS
(UDP/53, DoH, atau DoT), server me-relay ke upstream (SSH/proxy). Query type
bisa dipilih dan dikustom, resolver dan domain juga bebas diisi.

## Fitur

- **Query type pilihan:** TXT (16), A (1), AAAA (28), CNAME (5), NULL (10),
  plus **qtype custom numerik** (1–65535) lewat kolom tersendiri.
- **Resolver pilihan:** UDP `host:port`, DoH URL (`https://.../dns-query`),
  DoT `host:port` (TLS 853).
- **Encoding uplink qname:** `base32`, `hex`, `b64url`.
- **Domain tunnel custom**, port proxy lokal custom, interval polling custom.
- Auth user/pass dikirim di label hello (`u...`, `p...`).
- Foreground service + log realtime di UI.

## Struktur

```
├── app/
│   ├── build.gradle.kts
│   └── src/main/
│       ├── AndroidManifest.xml
│       ├── java/id/slowdns/tunnel/
│       │   ├── MainActivity.kt
│       │   ├── TunnelService.kt
│       │   └── core/
│       │       ├── Config.kt        # data config + qtype efektif
│       │       ├── DnsCodec.kt      # build/parse DNS wire format
│       │       ├── LabelCodec.kt    # encode payload → label qname
│       │       ├── DnsTransport.kt  # UDP / DoH / DoT
│       │       ├── TunnelCore.kt    # poll loop, frame, dispatch channel
│       │       └── LocalProxy.kt    # 127.0.0.1:port proxy TCP
│       └── res/                     # layout, tema, ikon vektor
├── server/slowdnsd.py               # server referensi (stdlib Python)
├── .github/workflows/build-apk.yml  # build APK otomatis di GitHub
└── build.gradle.kts / settings.gradle.kts / gradle.properties
```

## Build APK lewat GitHub (tanpa Android Studio)

1. Push repo ini ke GitHub (branch `main` atau `master`).
2. Tab **Actions** → workflow **Build SlowDNS Tunnel APK** → **Run workflow**
   (atau otomatis saat push).
3. Selesai → unduh artifact `slowdns-tunnel-debug-apk` di halaman run.
4. Install APK di Android (izinkan instalasi dari sumber tidak dikenal).

Build lokal (opsional): JDK 17 + Android SDK 34, lalu `gradle assembleDebug`;
APK keluar di `app/build/outputs/apk/debug/`.

## Menjalankan server referensi

Butuh VPS dengan domain sendiri. Arahkan satu subdomain (mis.
`tunnel.example.com`) ke IP VPS lewat A/AAAA record di DNS manager.

```bash
sudo python3 server/slowdnsd.py \
  --domain tunnel.example.com \
  --upstream 127.0.0.1:22 \
  --listen 0.0.0.0:53 \
  --answer txt \
  --auth alice:rahasia
```

- `--upstream`: tujuan relay. Contoh `127.0.0.1:22` (SSH); ganti dengan
  `127.0.0.1:1080` kalau kamu jalankan SOCKS/HTTP proxy di server.
- `--answer txt|a|aaaa|null|cname`: format balasan downlink, harus cocok
  dengan query type yang dipilih di klien (TXT paling stabil).
- `--tcp 0.0.0.0:53`: tambahan DNS-over-TCP opsional.
- Port 53 butuh root; tanpa root jalankan di port tinggi dan redirect:
  `iptables -t nat -A PREROUTING -p udp --dport 53 -j REDIRECT --to-ports 5353`.

## Pengisian di aplikasi

| Field | Isi |
|---|---|
| Server domain | `tunnel.example.com` (tanpa protokol) |
| Resolver mode | UDP / DOH / DOT |
| Resolver | UDP `1.1.1.1:53`, DoH `https://1.1.1.1/dns-query`, DoT `1.1.1.1:853` |
| Query type | TXT disarankan; dropdown + qtype custom numerik |
| Encoding | base32 default; hex / b64url untuk eksperimen |
| Local port | port proxy lokal, mis. `1080` |
| Poll interval | `800` ms; naikkan kalau paket hilang |
| Auth user/pass | sesuai `--auth` di server; kosongkan kalau server tanpa auth |

Setelah Connect, arahkan aplikasi (SSH client, browser via proxy) ke
`127.0.0.1:<local port>`.

## Protokol v1 dan batasan

- Frame: `cid(2) + len(2) + data`; uplink di-encode ke label qname,
  downlink ditaruh di record sesuai `--answer`.
- v1 mengoptimalkan satu aliran aktif per sesi; beberapa koneksi simultan
  diantre. Untuk proxy penuh multi-stream, tambahkan multiplexing di layer
  upstream (SSH `-D` sudah menyediakannya).
- Throughput DNS tunnel kecil (puluhan–ratusan kbps): cocok untuk SSH dan
  trafik teks, bukan video.
- Server pihak ketiga (dnstt/iodine publik) memakai format berbeda; engine
  `TunnelCore` dibuat terpisah agar adapter protokol lain bisa ditambahkan
  tanpa mengubah UI/transport.
