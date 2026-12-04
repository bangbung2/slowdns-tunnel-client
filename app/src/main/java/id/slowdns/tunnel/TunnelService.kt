package id.slowdns.tunnel

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import id.slowdns.tunnel.core.LocalProxy
import id.slowdns.tunnel.core.LogBus
import id.slowdns.tunnel.core.TunnelConfig
import id.slowdns.tunnel.core.TunnelCore

class TunnelService : Service() {

    companion object {
        const val ACTION_START = "id.slowdns.tunnel.START"
        const val ACTION_STOP = "id.slowdns.tunnel.STOP"
        private const val CHANNEL_ID = "slowdns_tunnel"
    }

    private var core: TunnelCore? = null
    private var proxy: LocalProxy? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopEverything()
            stopSelf()
            return START_NOT_STICKY
        }

        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(1, buildNotification(), ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
        } else {
            startForeground(1, buildNotification())
        }
        val cfg = fromExtras(intent)
        core = TunnelCore(cfg) { LogBus.log(it) }
        if (core!!.start()) {
            proxy = LocalProxy(cfg.localPort, core!!)
            proxy!!.start()
        } else {
            LogBus.log("start dibatalkan: cek resolver/domain")
            stopEverything()
            stopSelf()
        }
        return START_STICKY
    }

    private fun fromExtras(intent: Intent?): TunnelConfig {
        val e = intent ?: return TunnelConfig()
        return TunnelConfig(
            serverDomain = e.getStringExtra("domain") ?: TunnelConfig().serverDomain,
            resolverMode = e.getStringExtra("mode") ?: "UDP",
            resolver = e.getStringExtra("resolver") ?: "1.1.1.1:53",
            qtype = e.getIntExtra("qtype", 16),
            customQtype = e.getIntExtra("customQtype", 0),
            encoding = e.getStringExtra("encoding") ?: "base32",
            localPort = e.getIntExtra("localPort", 1080),
            pollMs = e.getIntExtra("pollMs", 800),
            user = e.getStringExtra("user") ?: "",
            pass = e.getStringExtra("pass") ?: ""
        )
    }

    private fun stopEverything() {
        proxy?.stop()
        proxy = null
        core?.stop()
        core = null
        LogBus.log("stopped")
    }

    override fun onDestroy() {
        stopEverything()
        super.onDestroy()
    }

    private fun buildNotification(): Notification {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "Tunnel", NotificationManager.IMPORTANCE_LOW)
            )
        }
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("SlowDNS Tunnel")
            .setContentText("Koneksi tunnel aktif")
            .setSmallIcon(R.drawable.ic_launcher)
            .setOngoing(true)
            .build()
    }
}
