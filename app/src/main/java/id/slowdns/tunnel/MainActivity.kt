package id.slowdns.tunnel

import android.Manifest
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import id.slowdns.tunnel.core.LogBus

class MainActivity : AppCompatActivity() {

    private data class QTypeOption(val label: String, val value: Int)

    private val qtypeOptions = listOf(
        QTypeOption("TXT (16)", 16),
        QTypeOption("A (1)", 1),
        QTypeOption("AAAA (28)", 28),
        QTypeOption("CNAME (5)", 5),
        QTypeOption("NULL (10)", 10)
    )

    private lateinit var prefs: SharedPreferences
    private var running = false

    private lateinit var edDomain: EditText
    private lateinit var spMode: Spinner
    private lateinit var edResolver: EditText
    private lateinit var spQtype: Spinner
    private lateinit var edCustomQtype: EditText
    private lateinit var spEncoding: Spinner
    private lateinit var edLocalPort: EditText
    private lateinit var edPollMs: EditText
    private lateinit var edUser: EditText
    private lateinit var edPass: EditText
    private lateinit var btnToggle: Button
    private lateinit var tvLog: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        prefs = getSharedPreferences("cfg", MODE_PRIVATE)

        edDomain = findViewById(R.id.edDomain)
        spMode = findViewById(R.id.spResolverMode)
        edResolver = findViewById(R.id.edResolver)
        spQtype = findViewById(R.id.spQueryType)
        edCustomQtype = findViewById(R.id.edCustomQtype)
        spEncoding = findViewById(R.id.spEncoding)
        edLocalPort = findViewById(R.id.edLocalPort)
        edPollMs = findViewById(R.id.edPollMs)
        edUser = findViewById(R.id.edUser)
        edPass = findViewById(R.id.edPass)
        btnToggle = findViewById(R.id.btnToggle)
        tvLog = findViewById(R.id.tvLog)

        spMode.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, listOf("UDP", "DOH", "DOT"))
        spQtype.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, qtypeOptions.map { it.label })
        spEncoding.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, listOf("base32", "hex", "b64url"))

        spMode.onItemSelectedListener = object : android.widget.AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: android.widget.AdapterView<*>?, view: android.view.View?, position: Int, id: Long) {
                val current = edResolver.text.toString().trim()
                val defaults = mapOf(
                    "UDP" to "1.1.1.1:53",
                    "DOH" to "https://1.1.1.1/dns-query",
                    "DOT" to "1.1.1.1:853"
                )
                val mode = spMode.selectedItem.toString()
                if (current.isEmpty() || current in defaults.values) {
                    edResolver.setText(defaults[mode])
                }
            }
            override fun onNothingSelected(parent: android.widget.AdapterView<*>?) = Unit
        }

        btnToggle.setOnClickListener {
            if (running) stopTunnel() else startTunnel()
        }

        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            ActivityCompat.requestPermissions(this, arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        }

        LogBus.listener = { line -> runOnUiThread { appendLog(line) } }
        loadPrefs()
    }

    override fun onDestroy() {
        LogBus.listener = null
        super.onDestroy()
    }

    private fun appendLog(line: String) {
        val existing = tvLog.text.toString()
        val lines = (existing + "\n" + line).trim().split("\n").takeLast(120)
        tvLog.text = lines.joinToString("\n")
    }

    private fun collect(): Map<String, Any> {
        val qtype = qtypeOptions[spQtype.selectedItemPosition].value
        val custom = edCustomQtype.text.toString().trim().toIntOrNull() ?: 0
        return mapOf(
            "domain" to edDomain.text.toString().trim().ifEmpty { "tunnel.example.com" },
            "mode" to spMode.selectedItem.toString(),
            "resolver" to edResolver.text.toString().trim().ifEmpty { "1.1.1.1:53" },
            "qtype" to qtype,
            "customQtype" to custom,
            "encoding" to spEncoding.selectedItem.toString(),
            "localPort" to (edLocalPort.text.toString().trim().toIntOrNull() ?: 1080),
            "pollMs" to (edPollMs.text.toString().trim().toIntOrNull() ?: 800),
            "user" to edUser.text.toString().trim(),
            "pass" to edPass.text.toString().trim()
        )
    }

    private fun startTunnel() {
        val cfg = collect()
        prefs.edit().apply {
            putString("domain", cfg["domain"] as String)
            putString("mode", cfg["mode"] as String)
            putString("resolver", cfg["resolver"] as String)
            putInt("qtype", cfg["qtype"] as Int)
            putInt("customQtype", cfg["customQtype"] as Int)
            putString("encoding", cfg["encoding"] as String)
            putInt("localPort", cfg["localPort"] as Int)
            putInt("pollMs", cfg["pollMs"] as Int)
            putString("user", cfg["user"] as String)
            putString("pass", cfg["pass"] as String)
        }.apply()

        val intent = Intent(this, TunnelService::class.java).apply {
            action = TunnelService.ACTION_START
            putExtra("domain", cfg["domain"] as String)
            putExtra("mode", cfg["mode"] as String)
            putExtra("resolver", cfg["resolver"] as String)
            putExtra("qtype", cfg["qtype"] as Int)
            putExtra("customQtype", cfg["customQtype"] as Int)
            putExtra("encoding", cfg["encoding"] as String)
            putExtra("localPort", cfg["localPort"] as Int)
            putExtra("pollMs", cfg["pollMs"] as Int)
            putExtra("user", cfg["user"] as String)
            putExtra("pass", cfg["pass"] as String)
        }
        ContextCompat.startForegroundService(this, intent)
        running = true
        btnToggle.text = "Disconnect"
        Toast.makeText(this, "Tunnel starting", Toast.LENGTH_SHORT).show()
    }

    private fun stopTunnel() {
        val intent = Intent(this, TunnelService::class.java).apply {
            action = TunnelService.ACTION_STOP
        }
        startService(intent)
        running = false
        btnToggle.text = "Connect"
    }

    private fun loadPrefs() {
        if (prefs.all.isEmpty()) return
        edDomain.setText(prefs.getString("domain", ""))
        edResolver.setText(prefs.getString("resolver", ""))
        edCustomQtype.setText(prefs.getInt("customQtype", 0).let { if (it == 0) "" else it.toString() })
        edLocalPort.setText(prefs.getInt("localPort", 1080).toString())
        edPollMs.setText(prefs.getInt("pollMs", 800).toString())
        edUser.setText(prefs.getString("user", ""))
        edPass.setText(prefs.getString("pass", ""))
        val mode = prefs.getString("mode", "UDP")
        spMode.setSelection(listOf("UDP", "DOH", "DOT").indexOf(mode).coerceAtLeast(0))
        val qt = prefs.getInt("qtype", 16)
        spQtype.setSelection(qtypeOptions.indexOfFirst { it.value == qt }.coerceAtLeast(0))
        val enc = prefs.getString("encoding", "base32") ?: "base32"
        spEncoding.setSelection(listOf("base32", "hex", "b64url").indexOf(enc).coerceAtLeast(0))
    }
}
