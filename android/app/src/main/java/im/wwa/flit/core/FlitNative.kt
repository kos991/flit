package im.wwa.flit.core

import org.json.JSONArray
import org.json.JSONObject

data class NodeItem(
    val id: String,
    val name: String,
    val protocol: String,
    val host: String,
    val port: Int,
    val link: String,
    val hopPorts: String? = null,
    val latencyMs: Int? = null, // null = untested, -1 = timeout/failed, >0 = ms
)

data class SpeedPoint(
    val upBps: Long,
    val downBps: Long,
)

data class FlitLaneStats(
    val floor: Int = 0,
    val live: Int = 0,
    val idle: Int = 0,
    val busy: Int = 0,
    val ewmaRttMs: Int? = null,
    val quicUdpAlive: Boolean = false,
    val quicUdpRttMs: Int? = null,
    val quicUdpHopPort: Int? = null,
    val quicUdpSessions: Long = 0,
    val quicUdpFallbacks: Long = 0,
)

data class EngineStats(
    val running: Boolean = false,
    val uptimeSecs: Long = 0,
    val routingMode: String = "rule",
    val activeNodeName: String = "",
    val activeNodeProtocol: String = "",
    val upBps: Long = 0,
    val downBps: Long = 0,
    val totalTxBytes: Long = 0,
    val totalRxBytes: Long = 0,
    val activeConnections: Int = 0,
    val totalConnections: Long = 0,
    val flitLane: FlitLaneStats? = null,
    val speedHistory: List<SpeedPoint> = emptyList(),
)

data class ConnLogItem(
    val id: Long,
    val tsMs: Long,
    val target: String,
    val dstIp: String,
    val dstPort: Int,
    val protocol: String,
    val action: String,
    val node: String,
    val txBytes: Long,
    val rxBytes: Long,
)

enum class AccessControlMode(val key: String) {
    ALL("all"),
    BYPASS_SELECTED("bypass"),
    PROXY_SELECTED("proxy");

    companion object {
        fun fromKey(k: String?): AccessControlMode =
            entries.firstOrNull { it.key == k } ?: ALL
    }
}

data class AppSettings(
    val routingMode: String = "rule",
    val quicUdpEnabled: Boolean = true,
    val udpHopPorts: String = "20000-29999",
    val stunAntiLeak: Boolean = true,
    val bypassLan: Boolean = true,
    val accessControlMode: AccessControlMode = AccessControlMode.ALL,
    val selectedPackages: Set<String> = emptySet(),
    val darkMode: String = "dark", // "dark", "light", "system"
    val dynamicColor: Boolean = false,
    val gatewayUrl: String = "http://192.168.0.138",
)

object FlitNative {
    @Volatile
    private var loaded = false

    @Volatile
    var loadError: String? = null
        private set

    init {
        try {
            System.loadLibrary("flit_android_core")
            loaded = true
        } catch (t: Throwable) {
            loadError = t.message ?: t.toString()
        }
    }

    fun isLoaded(): Boolean = loaded

    external fun nativeStartVpn(tunFd: Int, configJson: String): String
    external fun nativeStopVpn(): String
    external fun nativeSwitchNode(configJson: String): String
    external fun nativeSetMode(mode: String): String
    external fun nativeTestLatency(link: String, timeoutMs: Int): Int
    external fun nativeGetStats(): String
    external fun nativeGetConnections(): String
    external fun nativeClearConnections()
    external fun nativeParseLinks(raw: String): String

    fun buildConfigJson(node: NodeItem, settings: AppSettings): String {
        val obj = JSONObject()
        obj.put("node_link", node.link)
        obj.put("node_name", node.name)
        obj.put("routing_mode", settings.routingMode)
        obj.put("quic_udp_enabled", settings.quicUdpEnabled)
        obj.put("udp_hop_ports", node.hopPorts ?: settings.udpHopPorts)
        obj.put("stun_anti_leak", settings.stunAntiLeak)
        obj.put("bypass_lan", settings.bypassLan)
        obj.put("mtu", 1500)
        return obj.toString()
    }

    fun parseStats(raw: String): EngineStats {
        if (!loaded || raw.isBlank()) return EngineStats()
        return try {
            val j = JSONObject(raw)
            val laneObj = j.optJSONObject("flit_lane")
            val flitLane = laneObj?.let { l ->
                FlitLaneStats(
                    floor = l.optInt("floor", 0),
                    live = l.optInt("live", 0),
                    idle = l.optInt("idle", 0),
                    busy = l.optInt("busy", 0),
                    ewmaRttMs = if (l.isNull("ewma_rtt_ms")) null else l.optInt("ewma_rtt_ms"),
                    quicUdpAlive = l.optBoolean("quic_udp_alive", false),
                    quicUdpRttMs = if (l.isNull("quic_udp_rtt_ms")) null else l.optInt("quic_udp_rtt_ms"),
                    quicUdpHopPort = if (l.isNull("quic_udp_hop_port")) null else l.optInt("quic_udp_hop_port"),
                    quicUdpSessions = l.optLong("quic_udp_sessions", 0),
                    quicUdpFallbacks = l.optLong("quic_udp_fallbacks", 0),
                )
            }
            val histArr = j.optJSONArray("speed_history") ?: JSONArray()
            val hist = buildList {
                for (i in 0 until histArr.length()) {
                    val o = histArr.optJSONObject(i) ?: continue
                    add(SpeedPoint(o.optLong("up_bps", 0), o.optLong("down_bps", 0)))
                }
            }
            EngineStats(
                running = j.optBoolean("running", false),
                uptimeSecs = j.optLong("uptime_secs", 0),
                routingMode = j.optString("routing_mode", "rule"),
                activeNodeName = j.optString("active_node_name", ""),
                activeNodeProtocol = j.optString("active_node_protocol", ""),
                upBps = j.optLong("up_bps", 0),
                downBps = j.optLong("down_bps", 0),
                totalTxBytes = j.optLong("total_tx_bytes", 0),
                totalRxBytes = j.optLong("total_rx_bytes", 0),
                activeConnections = j.optInt("active_connections", 0),
                totalConnections = j.optLong("total_connections", 0),
                flitLane = flitLane,
                speedHistory = hist,
            )
        } catch (_: Throwable) {
            EngineStats()
        }
    }

    fun parseConnections(raw: String): List<ConnLogItem> {
        if (!loaded || raw.isBlank()) return emptyList()
        return try {
            val arr = JSONArray(raw)
            buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    add(
                        ConnLogItem(
                            id = o.optLong("id", 0),
                            tsMs = o.optLong("ts_ms", 0),
                            target = o.optString("target", ""),
                            dstIp = o.optString("dst_ip", ""),
                            dstPort = o.optInt("dst_port", 0),
                            protocol = o.optString("protocol", "TCP"),
                            action = o.optString("action", "PROXY"),
                            node = o.optString("node", ""),
                            txBytes = o.optLong("tx_bytes", 0),
                            rxBytes = o.optLong("rx_bytes", 0),
                        )
                    )
                }
            }
        } catch (_: Throwable) {
            emptyList()
        }
    }

    fun parseNodes(rawText: String): List<NodeItem> {
        if (!loaded) return emptyList()
        return try {
            val arr = JSONArray(nativeParseLinks(rawText))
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
                        )
                    )
                }
            }
        } catch (_: Throwable) {
            emptyList()
        }
    }
}
