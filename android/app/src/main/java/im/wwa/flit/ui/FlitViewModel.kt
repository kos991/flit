package im.wwa.flit.ui

import android.app.Application
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import im.wwa.flit.core.AccessControlMode
import im.wwa.flit.core.AppSettings
import im.wwa.flit.core.ConnLogItem
import im.wwa.flit.core.EngineStats
import im.wwa.flit.core.FlitNative
import im.wwa.flit.core.FlitStore
import im.wwa.flit.core.NodeItem
import im.wwa.flit.vpn.FlitVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class InstalledAppItem(
    val packageName: String,
    val label: String,
    val isSystem: Boolean,
)

class FlitViewModel(application: Application) : AndroidViewModel(application) {
    private val store = FlitStore(application)

    private val _nodes = MutableStateFlow(store.loadNodes())
    val nodes: StateFlow<List<NodeItem>> = _nodes.asStateFlow()

    private val _activeNodeId = MutableStateFlow(
        store.loadActiveNodeId() ?: _nodes.value.firstOrNull()?.id
    )
    val activeNodeId: StateFlow<String?> = _activeNodeId.asStateFlow()

    private val _settings = MutableStateFlow(store.loadSettings())
    val settings: StateFlow<AppSettings> = _settings.asStateFlow()

    private val _stats = MutableStateFlow(EngineStats())
    val stats: StateFlow<EngineStats> = _stats.asStateFlow()

    private val _connections = MutableStateFlow<List<ConnLogItem>>(emptyList())
    val connections: StateFlow<List<ConnLogItem>> = _connections.asStateFlow()

    private val _isTestingLatency = MutableStateFlow(false)
    val isTestingLatency: StateFlow<Boolean> = _isTestingLatency.asStateFlow()

    private val _isImporting = MutableStateFlow(false)
    val isImporting: StateFlow<Boolean> = _isImporting.asStateFlow()

    private val _toastMessage = MutableStateFlow<String?>(null)
    val toastMessage: StateFlow<String?> = _toastMessage.asStateFlow()

    private val _installedApps = MutableStateFlow<List<InstalledAppItem>>(emptyList())
    val installedApps: StateFlow<List<InstalledAppItem>> = _installedApps.asStateFlow()

    val vpnRunning: StateFlow<Boolean> = FlitVpnService.isRunning
    val vpnError: StateFlow<String?> = FlitVpnService.lastError

    init {
        startPolling()
    }

    private fun startPolling() {
        viewModelScope.launch(Dispatchers.IO) {
            while (isActive) {
                if (FlitNative.isLoaded()) {
                    val st = FlitNative.parseStats(FlitNative.nativeGetStats())
                    _stats.value = st
                    if (st.running) {
                        _connections.value = FlitNative.parseConnections(FlitNative.nativeGetConnections())
                    }
                }
                delay(1000)
            }
        }
    }

    fun postToast(msg: String) {
        _toastMessage.value = msg
    }

    fun clearToast() {
        _toastMessage.value = null
    }

    fun clearVpnError() {
        FlitVpnService.clearError()
    }

    fun activeNode(): NodeItem? {
        val list = _nodes.value
        return list.firstOrNull { it.id == _activeNodeId.value } ?: list.firstOrNull()
    }

    fun selectNode(node: NodeItem) {
        _activeNodeId.value = node.id
        store.saveActiveNodeId(node.id)
        if (FlitVpnService.isRunning.value) {
            FlitVpnService.switchNode(getApplication())
            postToast("已热切换到 ${node.name}")
        }
    }

    fun deleteNode(nodeId: String) {
        val updated = _nodes.value.filterNot { it.id == nodeId }
        _nodes.value = updated
        store.saveNodes(updated)
        if (_activeNodeId.value == nodeId) {
            val next = updated.firstOrNull()?.id
            _activeNodeId.value = next
            store.saveActiveNodeId(next)
            if (next != null && FlitVpnService.isRunning.value) {
                FlitVpnService.switchNode(getApplication())
            }
        }
    }

    fun setRoutingMode(mode: String) {
        val next = _settings.value.copy(routingMode = mode)
        _settings.value = next
        store.saveSettings(next)
        FlitVpnService.setMode(getApplication(), mode)
    }

    fun updateSettings(transform: (AppSettings) -> AppSettings) {
        val next = transform(_settings.value)
        _settings.value = next
        store.saveSettings(next)
        if (FlitVpnService.isRunning.value) {
            FlitVpnService.switchNode(getApplication())
        }
    }

    fun setAccessControlMode(mode: AccessControlMode) {
        val next = _settings.value.copy(accessControlMode = mode)
        _settings.value = next
        store.saveSettings(next)
    }

    fun togglePackageSelection(pkg: String) {
        val cur = _settings.value.selectedPackages.toMutableSet()
        if (!cur.add(pkg)) cur.remove(pkg)
        val next = _settings.value.copy(selectedPackages = cur)
        _settings.value = next
        store.saveSettings(next)
    }

    fun importFromText(raw: String) {
        viewModelScope.launch {
            _isImporting.value = true
            try {
                val parsed = withContext(Dispatchers.IO) {
                    val extracted = FlitStore.extractLinksFromGatewayOrSub(raw)
                    FlitNative.parseNodes(extracted)
                }
                if (parsed.isEmpty()) {
                    postToast("未识别到有效节点链接（支持 flit://、vless://、vmess://、hy2://、trojan://、ss://、anytls://）")
                } else {
                    mergeNodes(parsed)
                    postToast("成功导入 ${parsed.size} 个节点")
                }
            } finally {
                _isImporting.value = false
            }
        }
    }

    fun importFromUrl(url: String, bearerToken: String? = null) {
        viewModelScope.launch {
            _isImporting.value = true
            try {
                val parsed = withContext(Dispatchers.IO) {
                    val body = FlitStore.fetchTextUrl(url, bearerToken)
                    val extracted = FlitStore.extractLinksFromGatewayOrSub(body)
                    FlitNative.parseNodes(extracted)
                }
                if (parsed.isEmpty()) {
                    postToast("订阅内容中未解析到支持的节点")
                } else {
                    mergeNodes(parsed)
                    postToast("从远端导入 ${parsed.size} 个节点")
                }
            } catch (t: Throwable) {
                postToast("拉取失败: ${t.message ?: t.javaClass.simpleName}")
            } finally {
                _isImporting.value = false
            }
        }
    }

    private fun mergeNodes(incoming: List<NodeItem>) {
        val byLink = LinkedHashMap<String, NodeItem>()
        for (old in _nodes.value) {
            byLink[old.link] = old
        }
        for (n in incoming) {
            byLink[n.link] = n
        }
        val merged = byLink.values.toList()
        _nodes.value = merged
        store.saveNodes(merged)
        if (_activeNodeId.value == null || merged.none { it.id == _activeNodeId.value }) {
            val firstId = merged.firstOrNull()?.id
            _activeNodeId.value = firstId
            store.saveActiveNodeId(firstId)
        }
    }

    fun testAllLatencies() {
        if (_isTestingLatency.value) return
        val targets = _nodes.value
        if (targets.isEmpty()) {
            postToast("暂无可测速节点")
            return
        }
        viewModelScope.launch {
            _isTestingLatency.value = true
            try {
                val results = withContext(Dispatchers.IO) {
                    coroutineScope {
                        targets.map { n ->
                            async {
                                val rtt = if (FlitNative.isLoaded()) {
                                    FlitNative.nativeTestLatency(n.link, 5000)
                                } else {
                                    -1
                                }
                                n.id to rtt
                            }
                        }.awaitAll().toMap()
                    }
                }
                val updated = _nodes.value.map { n ->
                    val r = results[n.id]
                    if (r != null) n.copy(latencyMs = r) else n
                }
                _nodes.value = updated
                store.saveNodes(updated)
            } finally {
                _isTestingLatency.value = false
            }
        }
    }

    fun testSingleLatency(node: NodeItem) {
        viewModelScope.launch {
            val rtt = withContext(Dispatchers.IO) {
                if (FlitNative.isLoaded()) FlitNative.nativeTestLatency(node.link, 5000) else -1
            }
            val updated = _nodes.value.map { n ->
                if (n.id == node.id) n.copy(latencyMs = rtt) else n
            }
            _nodes.value = updated
            store.saveNodes(updated)
            postToast(if (rtt > 0) "${node.name}: ${rtt}ms" else "${node.name}: 连接超时")
        }
    }

    fun clearConnections() {
        viewModelScope.launch(Dispatchers.IO) {
            if (FlitNative.isLoaded()) {
                FlitNative.nativeClearConnections()
            }
            _connections.value = emptyList()
        }
    }

    fun exportAllLinks(): String = _nodes.value.joinToString("\n") { it.link }

    fun loadInstalledApps() {
        if (_installedApps.value.isNotEmpty()) return
        viewModelScope.launch(Dispatchers.IO) {
            val pm = getApplication<Application>().packageManager
            val selfPkg = getApplication<Application>().packageName
            val apps = pm.getInstalledApplications(PackageManager.GET_META_DATA)
                .filter { it.packageName != selfPkg }
                .map { info ->
                    InstalledAppItem(
                        packageName = info.packageName,
                        label = pm.getApplicationLabel(info).toString(),
                        isSystem = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0,
                    )
                }
                .sortedWith(compareBy<InstalledAppItem> { it.isSystem }.thenBy { it.label.lowercase() })
            _installedApps.value = apps
        }
    }
}
