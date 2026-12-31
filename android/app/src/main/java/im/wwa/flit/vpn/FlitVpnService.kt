package im.wwa.flit.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import im.wwa.flit.MainActivity
import im.wwa.flit.R
import im.wwa.flit.core.AccessControlMode
import im.wwa.flit.core.FlitNative
import im.wwa.flit.core.FlitStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.json.JSONObject

class FlitVpnService : VpnService() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var tunInterface: ParcelFileDescriptor? = null
    private var tickerJob: Job? = null

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpnInternal()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_SWITCH_NODE -> {
                serviceScope.launch {
                    val store = FlitStore(applicationContext)
                    val node = store.getActiveNode() ?: return@launch
                    val cfg = FlitNative.buildConfigJson(node, store.loadSettings())
                    FlitNative.nativeSwitchNode(cfg)
                    updateNotification(node.name, 0, 0)
                }
                return START_STICKY
            }
            ACTION_SET_MODE -> {
                val mode = intent.getStringExtra(EXTRA_MODE) ?: "rule"
                serviceScope.launch {
                    FlitNative.nativeSetMode(mode)
                }
                return START_STICKY
            }
            else -> {
                startVpnInternal()
                return START_STICKY
            }
        }
    }

    private fun startVpnInternal() {
        val store = FlitStore(applicationContext)
        val node = store.getActiveNode()
        if (node == null) {
            _lastError.value = "请先在「节点」页添加至少一个节点"
            stopSelf()
            return
        }
        val settings = store.loadSettings()

        val notification = buildNotification(node.name, "正在连接…")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notification)
        }

        stopEngineOnly()

        val builder = Builder()
            .setSession("Flit")
            .setMtu(1500)
            .addAddress("172.19.0.1", 30)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("172.19.0.2")

        // Critical: exclude Flit itself so all Rust outbound sockets use the physical network (zero loop!)
        when (settings.accessControlMode) {
            AccessControlMode.ALL -> {
                runCatching { builder.addDisallowedApplication(packageName) }
            }
            AccessControlMode.BYPASS_SELECTED -> {
                runCatching { builder.addDisallowedApplication(packageName) }
                for (pkg in settings.selectedPackages) {
                    if (pkg != packageName) {
                        runCatching { builder.addDisallowedApplication(pkg) }
                    }
                }
            }
            AccessControlMode.PROXY_SELECTED -> {
                val targets = settings.selectedPackages.filter { it != packageName }
                if (targets.isEmpty()) {
                    runCatching { builder.addDisallowedApplication(packageName) }
                } else {
                    for (pkg in targets) {
                        runCatching { builder.addAllowedApplication(pkg) }
                    }
                }
            }
        }

        val pfd = builder.establish()
        if (pfd == null) {
            _lastError.value = "无法建立 Android VPN 接口（请授予 VPN 权限）"
            _isRunning.value = false
            stopSelf()
            return
        }

        val rawFd = pfd.detachFd()
        tunInterface = null // ownership moved into Rust AsyncTunFd (OwnedFd)
        val cfgJson = FlitNative.buildConfigJson(node, settings)

        serviceScope.launch {
            val resRaw = FlitNative.nativeStartVpn(rawFd, cfgJson)
            val ok = runCatching { JSONObject(resRaw).optBoolean("ok", false) }.getOrDefault(false)
            if (!ok) {
                val err = runCatching { JSONObject(resRaw).optString("error", resRaw) }.getOrDefault(resRaw)
                _lastError.value = "启动内核失败: $err"
                _isRunning.value = false
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return@launch
            }
            _lastError.value = null
            _isRunning.value = true
            FlitTileService.requestRefresh(applicationContext)
            startNotificationTicker()
        }
    }

    private fun startNotificationTicker() {
        tickerJob?.cancel()
        tickerJob = serviceScope.launch {
            while (isActive && _isRunning.value) {
                delay(2000)
                val st = FlitNative.parseStats(FlitNative.nativeGetStats())
                if (!st.running) {
                    _isRunning.value = false
                    break
                }
                updateNotification(st.activeNodeName.ifBlank { "Flit" }, st.upBps, st.downBps)
            }
        }
    }

    private fun stopEngineOnly() {
        tickerJob?.cancel()
        tickerJob = null
        if (FlitNative.isLoaded()) {
            runCatching { FlitNative.nativeStopVpn() }
        }
        runCatching { tunInterface?.close() }
        tunInterface = null
    }

    private fun stopVpnInternal() {
        stopEngineOnly()
        _isRunning.value = false
        FlitTileService.requestRefresh(applicationContext)
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    override fun onRevoke() {
        stopVpnInternal()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpnInternal()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun ensureNotificationChannel() {
        val mgr = getSystemService(NotificationManager::class.java)
        val ch = NotificationChannel(
            CHANNEL_ID,
            "Flit VPN 运行状态",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            setShowBadge(false)
        }
        mgr.createNotificationChannel(ch)
    }

    private fun updateNotification(nodeName: String, upBps: Long, downBps: Long) {
        val text = "↑ ${formatRate(upBps)}  ·  ↓ ${formatRate(downBps)}"
        val mgr = getSystemService(NotificationManager::class.java)
        mgr.notify(NOTIF_ID, buildNotification(nodeName, text))
    }

    private fun buildNotification(title: String, subtitle: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, FlitVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_flit_tile)
            .setContentTitle("Flit · $title")
            .setContentText(subtitle)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openIntent)
            .addAction(0, "断开", stopIntent)
            .build()
    }

    companion object {
        const val ACTION_START = "im.wwa.flit.ACTION_START"
        const val ACTION_STOP = "im.wwa.flit.ACTION_STOP"
        const val ACTION_SWITCH_NODE = "im.wwa.flit.ACTION_SWITCH_NODE"
        const val ACTION_SET_MODE = "im.wwa.flit.ACTION_SET_MODE"
        const val EXTRA_MODE = "mode"
        private const val CHANNEL_ID = "flit_vpn_channel"
        private const val NOTIF_ID = 1001

        private val _isRunning = MutableStateFlow(false)
        val isRunning: StateFlow<Boolean> = _isRunning

        private val _lastError = MutableStateFlow<String?>(null)
        val lastError: StateFlow<String?> = _lastError

        fun clearError() {
            _lastError.value = null
        }

        fun start(context: Context) {
            val intent = Intent(context, FlitVpnService::class.java).setAction(ACTION_START)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            context.startService(Intent(context, FlitVpnService::class.java).setAction(ACTION_STOP))
        }

        fun switchNode(context: Context) {
            if (_isRunning.value) {
                context.startService(Intent(context, FlitVpnService::class.java).setAction(ACTION_SWITCH_NODE))
            }
        }

        fun setMode(context: Context, mode: String) {
            if (_isRunning.value) {
                context.startService(
                    Intent(context, FlitVpnService::class.java)
                        .setAction(ACTION_SET_MODE)
                        .putExtra(EXTRA_MODE, mode)
                )
            }
        }

        fun formatRate(bps: Long): String {
            val kb = bps / 1024.0
            return when {
                bps < 1024 -> "${bps} B/s"
                kb < 1024 -> String.format("%.1f KB/s", kb)
                else -> String.format("%.2f MB/s", kb / 1024.0)
            }
        }
    }
}
