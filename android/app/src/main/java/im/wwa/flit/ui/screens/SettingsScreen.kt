package im.wwa.flit.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import im.wwa.flit.core.AccessControlMode
import im.wwa.flit.ui.FlitViewModel

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(vm: FlitViewModel) {
    val settings by vm.settings.collectAsState()
    val installedApps by vm.installedApps.collectAsState()
    val clipboard = LocalClipboardManager.current

    var hopInput by remember(settings.udpHopPorts) { mutableStateOf(settings.udpHopPorts) }
    var showAppPicker by remember { mutableStateOf(false) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            Text("工具与设置", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
        }

        // Section 1: flit-lane Protocol Tuning
        item {
            SettingsCard(title = "Flit-Lane 协议与防泄漏") {
                SwitchRow(
                    title = "QUIC/H3 UDP 伴生通道",
                    subtitle = "游戏/语音走独立低抖动 QUIC BBR，断网自动回落 TCP",
                    checked = settings.quicUdpEnabled,
                    onCheckedChange = { v -> vm.updateSettings { it.copy(quicUdpEnabled = v) } },
                )
                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedTextField(
                        value = hopInput,
                        onValueChange = { hopInput = it },
                        label = { Text("UDP 跳端口区间（留空关闭）") },
                        placeholder = { Text("20000-29999") },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(onClick = {
                        vm.updateSettings { it.copy(udpHopPorts = hopInput.trim()) }
                        vm.postToast("已保存跳端口设置")
                    }) {
                        Text("应用")
                    }
                }
                Spacer(Modifier.height(8.dp))
                SwitchRow(
                    title = "WebRTC STUN 防泄漏",
                    subtitle = "强制 STUN 探测走代理节点，隐藏手机真实公网 IP",
                    checked = settings.stunAntiLeak,
                    onCheckedChange = { v -> vm.updateSettings { it.copy(stunAntiLeak = v) } },
                )
                Spacer(Modifier.height(8.dp))
                SwitchRow(
                    title = "绕过局域网与私有网段",
                    subtitle = "直连 192.168.x.x / 10.x.x.x / 100.64.x.x (NetBird)",
                    checked = settings.bypassLan,
                    onCheckedChange = { v -> vm.updateSettings { it.copy(bypassLan = v) } },
                )
            }
        }

        // Section 2: FlClash-style Per-App Access Control
        item {
            SettingsCard(title = "分应用代理（Access Control）") {
                val acModes = listOf(
                    AccessControlMode.ALL to "全部代理",
                    AccessControlMode.BYPASS_SELECTED to "绕过所选",
                    AccessControlMode.PROXY_SELECTED to "仅代理所选",
                )
                SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                    acModes.forEachIndexed { i, (m, label) ->
                        SegmentedButton(
                            shape = SegmentedButtonDefaults.itemShape(index = i, count = acModes.size),
                            selected = settings.accessControlMode == m,
                            onClick = { vm.setAccessControlMode(m) },
                            label = { Text(label, maxLines = 1) },
                        )
                    }
                }
                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable {
                            vm.loadInstalledApps()
                            showAppPicker = true
                        }
                        .padding(vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Rounded.Apps, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                        Spacer(Modifier.width(10.dp))
                        Column {
                            Text("选择应用列表", style = MaterialTheme.typography.titleSmall)
                            Text(
                                "已选 ${settings.selectedPackages.size} 个应用（修改后重连 VPN 生效）",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                    Icon(Icons.Rounded.ChevronRight, contentDescription = null)
                }
            }
        }

        // Section 3: Appearance & Backup
        item {
            SettingsCard(title = "外观与备份") {
                val themes = listOf("dark" to "深色", "light" to "浅色", "system" to "跟随系统")
                SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                    themes.forEachIndexed { i, (k, label) ->
                        SegmentedButton(
                            shape = SegmentedButtonDefaults.itemShape(index = i, count = themes.size),
                            selected = settings.darkMode == k,
                            onClick = { vm.updateSettings { it.copy(darkMode = k) } },
                            label = { Text(label) },
                        )
                    }
                }
                Spacer(Modifier.height(10.dp))
                SwitchRow(
                    title = "Material You 动态取色",
                    subtitle = "Android 12+ 跟随系统壁纸主题色",
                    checked = settings.dynamicColor,
                    onCheckedChange = { v -> vm.updateSettings { it.copy(dynamicColor = v) } },
                )
                Spacer(Modifier.height(10.dp))
                OutlinedButton(
                    modifier = Modifier.fillMaxWidth(),
                    onClick = {
                        val exported = vm.exportAllLinks()
                        if (exported.isBlank()) {
                            vm.postToast("暂无可导出节点")
                        } else {
                            clipboard.setText(AnnotatedString(exported))
                            vm.postToast("已复制全部节点链接到剪贴板")
                        }
                    },
                ) {
                    Icon(Icons.Rounded.ContentCopy, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("导出全部节点链接")
                }
            }
        }
    }

    if (showAppPicker) {
        LaunchedEffect(Unit) { vm.loadInstalledApps() }
        var search by remember { mutableStateOf("") }
        var showSystem by remember { mutableStateOf(false) }

        val visibleApps = remember(installedApps, search, showSystem) {
            val q = search.trim().lowercase()
            installedApps.filter { app ->
                (showSystem || !app.isSystem) &&
                    (q.isEmpty() || app.label.lowercase().contains(q) || app.packageName.lowercase().contains(q))
            }
        }

        ModalBottomSheet(onDismissRequest = { showAppPicker = false }) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .fillMaxHeight(0.82f)
                    .padding(horizontal = 16.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text("选择应用（已选 ${settings.selectedPackages.size}）", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("系统应用", style = MaterialTheme.typography.labelMedium)
                        Checkbox(checked = showSystem, onCheckedChange = { showSystem = it })
                    }
                }
                OutlinedTextField(
                    value = search,
                    onValueChange = { search = it },
                    placeholder = { Text("搜索应用名或包名…") },
                    leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(8.dp))
                LazyColumn(modifier = Modifier.weight(1f)) {
                    items(visibleApps, key = { it.packageName }) { app ->
                        val checked = settings.selectedPackages.contains(app.packageName)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { vm.togglePackageSelection(app.packageName) }
                                .padding(vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Checkbox(
                                checked = checked,
                                onCheckedChange = { vm.togglePackageSelection(app.packageName) },
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(app.label, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text(
                                    app.packageName,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingsCard(title: String, content: @Composable () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f)
        ),
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.primary,
            )
            Spacer(Modifier.height(12.dp))
            content()
        }
    }
}

@Composable
private fun SwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium)
            Text(
                subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Spacer(Modifier.width(12.dp))
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}
