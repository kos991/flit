package im.wwa.flit.core

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL

class FlitStore(context: Context) {
    private val prefs = context.getSharedPreferences("flit_android_prefs", Context.MODE_PRIVATE)

    fun loadNodes(): List<NodeItem> {
        val raw = prefs.getString(KEY_NODES, null) ?: return emptyList()
        return try {
            val arr = JSONArray(raw)
            buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    add(
                        NodeItem(
                            id = o.optString("id"),
                            name = o.optString("name"),
                            protocol = o.optString("protocol"),
                            host = o.optString("host"),
                            port = o.optInt("port", 443),
                            link = o.optString("link"),
                            hopPorts = if (o.isNull("hop_ports")) null else o.optString("hop_ports"),
                            latencyMs = if (o.isNull("latency_ms")) null else o.optInt("latency_ms"),
                        )
                    )
                }
            }
        } catch (_: Throwable) {
            emptyList()
        }
    }

    fun saveNodes(nodes: List<NodeItem>) {
        val arr = JSONArray()
        for (n in nodes) {
            val o = JSONObject()
            o.put("id", n.id)
            o.put("name", n.name)
            o.put("protocol", n.protocol)
            o.put("host", n.host)
            o.put("port", n.port)
            o.put("link", n.link)
            if (n.hopPorts != null) o.put("hop_ports", n.hopPorts) else o.put("hop_ports", JSONObject.NULL)
            if (n.latencyMs != null) o.put("latency_ms", n.latencyMs) else o.put("latency_ms", JSONObject.NULL)
            arr.put(o)
        }
        prefs.edit().putString(KEY_NODES, arr.toString()).apply()
    }

    fun loadActiveNodeId(): String? = prefs.getString(KEY_ACTIVE_NODE_ID, null)

    fun saveActiveNodeId(id: String?) {
        prefs.edit().putString(KEY_ACTIVE_NODE_ID, id).apply()
    }

    fun loadSettings(): AppSettings {
        val pkgs = prefs.getStringSet(KEY_SELECTED_PKGS, emptySet()) ?: emptySet()
        return AppSettings(
            routingMode = prefs.getString(KEY_ROUTING_MODE, "rule") ?: "rule",
            quicUdpEnabled = prefs.getBoolean(KEY_QUIC_UDP, true),
            udpHopPorts = prefs.getString(KEY_UDP_HOP, "20000-29999") ?: "20000-29999",
            stunAntiLeak = prefs.getBoolean(KEY_STUN_ANTI_LEAK, true),
            bypassLan = prefs.getBoolean(KEY_BYPASS_LAN, true),
            accessControlMode = AccessControlMode.fromKey(prefs.getString(KEY_AC_MODE, "all")),
            selectedPackages = pkgs.toSet(),
            darkMode = prefs.getString(KEY_DARK_MODE, "dark") ?: "dark",
            dynamicColor = prefs.getBoolean(KEY_DYNAMIC_COLOR, false),
            gatewayUrl = prefs.getString(KEY_GATEWAY_URL, "http://192.168.0.138") ?: "http://192.168.0.138",
        )
    }

    fun saveSettings(s: AppSettings) {
        prefs.edit()
            .putString(KEY_ROUTING_MODE, s.routingMode)
            .putBoolean(KEY_QUIC_UDP, s.quicUdpEnabled)
            .putString(KEY_UDP_HOP, s.udpHopPorts)
            .putBoolean(KEY_STUN_ANTI_LEAK, s.stunAntiLeak)
            .putBoolean(KEY_BYPASS_LAN, s.bypassLan)
            .putString(KEY_AC_MODE, s.accessControlMode.key)
            .putStringSet(KEY_SELECTED_PKGS, s.selectedPackages)
            .putString(KEY_DARK_MODE, s.darkMode)
            .putBoolean(KEY_DYNAMIC_COLOR, s.dynamicColor)
            .putString(KEY_GATEWAY_URL, s.gatewayUrl)
            .apply()
    }

    fun getActiveNode(): NodeItem? {
        val nodes = loadNodes()
        val id = loadActiveNodeId()
        return nodes.firstOrNull { it.id == id } ?: nodes.firstOrNull()
    }

    companion object {
        private const val KEY_NODES = "nodes_v1"
        private const val KEY_ACTIVE_NODE_ID = "active_node_id"
        private const val KEY_ROUTING_MODE = "routing_mode"
        private const val KEY_QUIC_UDP = "quic_udp_enabled"
        private const val KEY_UDP_HOP = "udp_hop_ports"
        private const val KEY_STUN_ANTI_LEAK = "stun_anti_leak"
        private const val KEY_BYPASS_LAN = "bypass_lan"
        private const val KEY_AC_MODE = "access_control_mode"
        private const val KEY_SELECTED_PKGS = "selected_packages"
        private const val KEY_DARK_MODE = "dark_mode"
        private const val KEY_DYNAMIC_COLOR = "dynamic_color"
        private const val KEY_GATEWAY_URL = "gateway_url"

        fun fetchTextUrl(urlStr: String, bearerToken: String? = null): String {
            val conn = (URL(urlStr.trim()).openConnection() as HttpURLConnection).apply {
                connectTimeout = 10_000
                readTimeout = 15_000
                requestMethod = "GET"
                setRequestProperty("User-Agent", "FlitAndroid/0.1 (FlClash-compat)")
                if (!bearerToken.isNullOrBlank()) {
                    setRequestProperty("Authorization", "Bearer ${bearerToken.trim()}")
                }
            }
            try {
                val code = conn.responseCode
                val stream = if (code in 200..299) conn.inputStream else conn.errorStream
                val body = BufferedReader(InputStreamReader(stream, Charsets.UTF_8)).use { it.readText() }
                if (code !in 200..299) {
                    throw IllegalStateException("HTTP $code: ${body.take(120)}")
                }
                return body
            } finally {
                conn.disconnect()
            }
        }

        /** Extracts share links from either Flit gateway `/api/v1/nodes` JSON or raw/base64 subscriptions. */
        fun extractLinksFromGatewayOrSub(body: String): String {
            val trimmed = body.trim()
            if (trimmed.startsWith("{")) {
                return try {
                    val root = JSONObject(trimmed)
                    val arr = root.optJSONArray("nodes") ?: return trimmed
                    val links = mutableListOf<String>()
                    for (i in 0 until arr.length()) {
                        val n = arr.optJSONObject(i) ?: continue
                        val link = n.optString("share_link").ifBlank { n.optString("link") }
                        if (link.isNotBlank()) links.add(link)
                    }
                    if (links.isNotEmpty()) links.joinToString("\n") else trimmed
                } catch (_: Throwable) {
                    trimmed
                }
            }
            return trimmed
        }
    }
}
