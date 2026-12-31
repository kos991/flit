package im.wwa.flit.ui.screens

import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material.icons.rounded.Stop
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import im.wwa.flit.core.AccessControlMode
import im.wwa.flit.core.FlitNative
import im.wwa.flit.core.SpeedPoint
import im.wwa.flit.ui.FlitViewModel
import im.wwa.flit.ui.theme.FlitAmber
import im.wwa.flit.ui.theme.FlitCyan
import im.wwa.flit.ui.theme.FlitGreen
import im.wwa.flit.ui.theme.FlitPurple
import im.wwa.flit.ui.theme.FlitRed
import im.wwa.flit.vpn.FlitVpnService

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DashboardScreen(
    vm: FlitViewModel,
    onToggleVpn: (Boolean) -> Unit,
    onGoProxies: () -> Unit,
    onGoSettings: () -> Unit,
) {
    val nodes by vm.nodes.collectAsState()
    val activeId by vm.activeNodeId.collectAsState()
    val settings by vm.settings.collectAsState()
    val stats by vm.stats.collectAsState()
    val vpnRunning by vm.vpnRunning.collectAsState()

    val isRunning = vpnRunning || stats.running
    val activeNode = nodes.firstOrNull { it.id == activeId } ?: nodes.firstOrNull()

    val fabBg by animateColorAsState(
        targetValue = if (isRunning) FlitRed else MaterialTheme.colorScheme.primary,
        label = "fab_color"
    )

    Box(modifier = Modifier.fillMaxSize()) {
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 96.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column {
                        Text(
                            text = "Flit",
                            style = MaterialTheme.typography.headlineMedium,
                            fontWeight = FontWeight.Bold,
                        )
                        Text(
                            text = if (isRunning) {
                                "运行中 · ${formatUptime(stats.uptimeSecs)}"
                            } else {
                                "纯 Rust flit-lane 代理核心"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = if (isRunning) FlitGreen else MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    StatusPill(
                        text = if (isRunning) "已保护" else "未连接",
                        color = if (isRunning) FlitGreen else MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            if (!FlitNative.isLoaded()) {
                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = FlitRed.copy(alpha = 0.14f)),
                        shape = RoundedCornerShape(16.dp),
                    ) {
                        Text(
                            text = "内核库加载异常: ${FlitNative.loadError ?: "unknown"}",
                            modifier = Modifier.padding(14.dp),
                            color = FlitRed,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
            }

            // 1. FlClash-style Hero Exit Node Card
            item {
                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(20.dp))
                        .clickable { onGoProxies() },
                    shape = RoundedCornerShape(20.dp),
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.72f)
                    ),
                ) {
                    Column(modifier = Modifier.padding(16.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(
                                text = "当前出口节点",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                if (activeNode != null) {
                                    ProtocolBadge(activeNode.protocol)
                                }
                                Spacer(Modifier.width(4.dp))
                                Icon(
                                    Icons.Rounded.ChevronRight,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.size(18.dp),
                                )
                            }
                        }
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = activeNode?.name ?: "尚未添加节点（点此导入）",
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        if (activeNode != null) {
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = "${activeNode.host}:${activeNode.port}",
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Spacer(Modifier.height(12.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            val lane = stats.flitLane
                            val rttText = when {
                                lane?.ewmaRttMs != null -> "${lane.ewmaRttMs} ms"
                                activeNode?.latencyMs != null && activeNode.latencyMs > 0 -> "${activeNode.latencyMs} ms"
                                else -> "待测速"
                            }
                            MiniInfoChip(
                                icon = Icons.Rounded.Bolt,
                                label = "延迟 $rttText",
                                tint = FlitCyan,
                                modifier = Modifier.clickable(enabled = activeNode != null) {
                                    activeNode?.let { vm.testSingleLatency(it) }
                                }
                            )
                            if (activeNode?.protocol == "flit-lane") {
                                val hopLabel = lane?.quicUdpHopPort?.let { "QUIC :$it" }
                                    ?: if (settings.quicUdpEnabled) "QUIC UDP" else "TCP 模式"
                                MiniInfoChip(
                                    icon = Icons.Rounded.Speed,
                                    label = hopLabel,
                                    tint = if (lane?.quicUdpAlive == true) FlitGreen else FlitPurple,
                                )
                            }
                        }
                    }
                }
            }

            // 2. FlClash-style Outbound Mode 3-segment switcher
            item {
                val modes = listOf("rule" to "规则分流", "global" to "全局代理", "direct" to "全局直连")
                SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                    modes.forEachIndexed { idx, (key, title) ->
                        SegmentedButton(
                            shape = SegmentedButtonDefaults.itemShape(index = idx, count = modes.size),
                            selected = settings.routingMode == key,
                            onClick = { vm.setRoutingMode(key) },
                            label = { Text(title, maxLines = 1) },
                        )
                    }
                }
            }

            // 3. FlClash-style Live Speed Graph & Traffic Card
            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(20.dp),
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f)
                    ),
                ) {
                    Column(modifier = Modifier.padding(16.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = "实时流量",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                text = "活跃连接 ${stats.activeConnections}",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                fontFamily = FontFamily.Monospace,
                            )
                        }
                        Spacer(Modifier.height(10.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Column {
                                Text("下载 ↓", style = MaterialTheme.typography.labelSmall, color = FlitGreen)
                                Text(
                                    text = FlitVpnService.formatRate(stats.downBps),
                                    style = MaterialTheme.typography.titleMedium,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.Bold,
                                )
                                Text(
                                    text = "总计 ${formatBytes(stats.totalRxBytes)}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            Column(horizontalAlignment = Alignment.End) {
                                Text("上传 ↑", style = MaterialTheme.typography.labelSmall, color = FlitCyan)
                                Text(
                                    text = FlitVpnService.formatRate(stats.upBps),
                                    style = MaterialTheme.typography.titleMedium,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.Bold,
                                )
                                Text(
                                    text = "总计 ${formatBytes(stats.totalTxBytes)}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                        Spacer(Modifier.height(12.dp))
                        SpeedSparkline(
                            history = stats.speedHistory,
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(86.dp),
                        )
                    }
                }
            }

            // 4. Two-column Quick Status Grid (Flit-Lane Health + Access Control)
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    val lane = stats.flitLane
                    Card(
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(18.dp),
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f)
                        ),
                    ) {
                        Column(modifier = Modifier.padding(14.dp)) {
                            Icon(
                                Icons.Rounded.Shield,
                                contentDescription = null,
                                tint = FlitCyan,
                                modifier = Modifier.size(20.dp),
                            )
                            Spacer(Modifier.height(8.dp))
                            Text("通道与防护", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = if (isRunning && lane != null) {
                                    "活通道 ${lane.live}/${lane.floor}"
                                } else {
                                    if (settings.stunAntiLeak) "STUN防漏 已开" else "STUN防漏 已关"
                                },
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                text = if (lane != null && isRunning) {
                                    "UDP回落 ${lane.quicUdpFallbacks}"
                                } else {
                                    "PQC TLS 1.3"
                                },
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }

                    Card(
                        modifier = Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(18.dp))
                            .clickable { onGoSettings() },
                        shape = RoundedCornerShape(18.dp),
                        colors = CardDefaults.cardColors(
                            containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f)
                        ),
                    ) {
                        Column(modifier = Modifier.padding(14.dp)) {
                            Icon(
                                Icons.Rounded.Apps,
                                contentDescription = null,
                                tint = FlitPurple,
                                modifier = Modifier.size(20.dp),
                            )
                            Spacer(Modifier.height(8.dp))
                            Text("分应用代理", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = when (settings.accessControlMode) {
                                    AccessControlMode.ALL -> "全部应用"
                                    AccessControlMode.BYPASS_SELECTED -> "绕过 ${settings.selectedPackages.size} 个"
                                    AccessControlMode.PROXY_SELECTED -> "仅代理 ${settings.selectedPackages.size} 个"
                                },
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                text = "点击配置黑白名单",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
        }

        ExtendedFloatingActionButton(
            onClick = { onToggleVpn(isRunning) },
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(20.dp),
            containerColor = fabBg,
            contentColor = Color.White,
            icon = {
                Icon(
                    imageVector = if (isRunning) Icons.Rounded.Stop else Icons.Rounded.PlayArrow,
                    contentDescription = if (isRunning) "停止" else "启动",
                )
            },
            text = {
                Text(
                    text = if (isRunning) "断开" else "启动",
                    fontWeight = FontWeight.Bold,
                )
            },
        )
    }
}

@Composable
private fun SpeedSparkline(history: List<SpeedPoint>, modifier: Modifier = Modifier) {
    val gridColor = MaterialTheme.colorScheme.outline.copy(alpha = 0.35f)
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        // Subtle horizontal grid lines
        for (i in 1..2) {
            val y = h * i / 3f
            drawLine(gridColor, Offset(0f, y), Offset(w, y), strokeWidth = 1f)
        }
        val pts = if (history.size >= 2) history else listOf(SpeedPoint(0, 0), SpeedPoint(0, 0))
        val maxVal = pts.maxOf { maxOf(it.upBps, it.downBps) }.coerceAtLeast(16 * 1024L).toFloat()
        val stepX = w / (pts.size - 1).coerceAtLeast(1)

        fun drawSeries(values: List<Long>, strokeColor: Color) {
            val line = Path()
            val fill = Path()
            values.forEachIndexed { i, v ->
                val x = i * stepX
                val y = h - (v.toFloat() / maxVal).coerceIn(0f, 1f) * (h - 6f) - 3f
                if (i == 0) {
                    line.moveTo(x, y)
                    fill.moveTo(x, h)
                    fill.lineTo(x, y)
                } else {
                    line.lineTo(x, y)
                    fill.lineTo(x, y)
                }
            }
            fill.lineTo(w, h)
            fill.close()
            drawPath(
                path = fill,
                brush = Brush.verticalGradient(
                    colors = listOf(strokeColor.copy(alpha = 0.28f), Color.Transparent)
                ),
            )
            drawPath(
                path = line,
                color = strokeColor,
                style = Stroke(width = 3.5f, cap = StrokeCap.Round),
            )
        }

        drawSeries(pts.map { it.downBps }, FlitGreen)
        drawSeries(pts.map { it.upBps }, FlitCyan)
    }
}

@Composable
fun StatusPill(text: String, color: Color) {
    Row(
        modifier = Modifier
            .clip(RoundedCornerShape(50))
            .background(color.copy(alpha = 0.14f))
            .border(1.dp, color.copy(alpha = 0.35f), RoundedCornerShape(50))
            .padding(horizontal = 12.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier
                .size(8.dp)
                .clip(CircleShape)
                .background(color)
        )
        Spacer(Modifier.width(6.dp))
        Text(text, color = color, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
fun ProtocolBadge(proto: String) {
    val (label, color) = when (proto.lowercase()) {
        "flit-lane" -> "FLIT PQC" to FlitCyan
        "vless" -> "VLESS" to FlitPurple
        "vmess" -> "VMESS" to FlitAmber
        "hysteria2" -> "HY2" to FlitGreen
        else -> proto.uppercase() to MaterialTheme.colorScheme.onSurfaceVariant
    }
    Surface(
        color = color.copy(alpha = 0.16f),
        shape = RoundedCornerShape(6.dp),
    ) {
        Text(
            text = label,
            color = color,
            fontSize = 10.sp,
            fontWeight = FontWeight.Bold,
            fontFamily = FontFamily.Monospace,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
        )
    }
}

@Composable
private fun MiniInfoChip(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    label: String,
    tint: Color,
    modifier: Modifier = Modifier,
) {
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(10.dp))
            .background(tint.copy(alpha = 0.12f))
            .padding(horizontal = 10.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(icon, contentDescription = null, tint = tint, modifier = Modifier.size(14.dp))
        Spacer(Modifier.width(4.dp))
        Text(label, color = tint, fontSize = 12.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Medium)
    }
}

fun formatBytes(bytes: Long): String {
    val kb = bytes / 1024.0
    val mb = kb / 1024.0
    val gb = mb / 1024.0
    return when {
        bytes < 1024 -> "${bytes} B"
        kb < 1024 -> String.format("%.1f KB", kb)
        mb < 1024 -> String.format("%.2f MB", mb)
        else -> String.format("%.2f GB", gb)
    }
}

private fun formatUptime(secs: Long): String {
    val h = secs / 3600
    val m = (secs % 3600) / 60
    val s = secs % 60
    return if (h > 0) String.format("%02d:%02d:%02d", h, m, s) else String.format("%02d:%02d", m, s)
}
