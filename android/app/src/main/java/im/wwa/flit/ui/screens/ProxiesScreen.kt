package im.wwa.flit.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Router
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import im.wwa.flit.core.NodeItem
import im.wwa.flit.ui.FlitViewModel
import im.wwa.flit.ui.theme.FlitAmber
import im.wwa.flit.ui.theme.FlitGreen
import im.wwa.flit.ui.theme.FlitRed

@OptIn(ExperimentalMaterial3Api::class, ExperimentalFoundationApi::class)
@Composable
fun ProxiesScreen(vm: FlitViewModel) {
    val nodes by vm.nodes.collectAsState()
    val activeId by vm.activeNodeId.collectAsState()
    val testing by vm.isTestingLatency.collectAsState()
    val importing by vm.isImporting.collectAsState()
    val settings by vm.settings.collectAsState()

    var filterProto by remember { mutableStateOf("all") }
    var showImportSheet by remember { mutableStateOf(false) }
    var deleteCandidate by remember { mutableStateOf<NodeItem?>(null) }

    val filtered = remember(nodes, filterProto) {
        if (filterProto == "all") nodes
        else nodes.filter { it.protocol.equals(filterProto, ignoreCase = true) }
    }

    Box(modifier = Modifier.fillMaxSize()) {
        Column(modifier = Modifier.fillMaxSize()) {
            // Top Header
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 14.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column {
                    Text("代理节点", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
                    Text(
                        "${nodes.size} 个节点 · 点击热切换 · 长按删除",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                IconButton(
                    onClick = { vm.testAllLatencies() },
                    enabled = !testing && nodes.isNotEmpty(),
                ) {
                    if (testing) {
                        CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                    } else {
                        Icon(Icons.Rounded.Bolt, contentDescription = "全部测速", tint = MaterialTheme.colorScheme.primary)
                    }
                }
            }

            // Protocol Filter Chips (FlClash style)
            val filters = listOf(
                "all" to "全部",
                "flit-lane" to "Flit",
                "vless" to "VLESS",
                "vmess" to "VMess",
                "hysteria2" to "Hy2",
                "anytls" to "AnyTLS",
            )
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState())
                    .padding(horizontal = 16.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                for ((key, label) in filters) {
                    FilterChip(
                        selected = filterProto == key,
                        onClick = { filterProto = key },
                        label = { Text(label) },
                    )
                }
            }

            Spacer(Modifier.height(8.dp))

            if (filtered.isEmpty()) {
                Box(
                    modifier = Modifier.fillMaxSize(),
                    contentAlignment = Alignment.Center,
                ) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Text(
                            text = if (nodes.isEmpty()) "还没有节点" else "当前筛选下无节点",
                            style = MaterialTheme.typography.titleMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Spacer(Modifier.height(8.dp))
                        Button(onClick = { showImportSheet = true }) {
                            Icon(Icons.Rounded.Add, contentDescription = null)
                            Spacer(Modifier.width(6.dp))
                            Text("导入节点 / 订阅")
                        }
                    }
                }
            } else {
                // FlClash-style 2-column compact node grid
                LazyVerticalGrid(
                    columns = GridCells.Fixed(2),
                    contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 92.dp),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    items(filtered, key = { it.id }) { node ->
                        val selected = node.id == activeId
                        val borderColor = if (selected) {
                            MaterialTheme.colorScheme.primary
                        } else {
                            MaterialTheme.colorScheme.outlineVariant
                        }
                        Card(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(16.dp))
                                .combinedClickable(
                                    onClick = { vm.selectNode(node) },
                                    onLongClick = { deleteCandidate = node },
                                ),
                            shape = RoundedCornerShape(16.dp),
                            border = BorderStroke(if (selected) 1.8.dp else 1.dp, borderColor),
                            colors = CardDefaults.cardColors(
                                containerColor = if (selected) {
                                    MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.42f)
                                } else {
                                    MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.58f)
                                }
                            ),
                        ) {
                            Column(modifier = Modifier.padding(12.dp)) {
                                Text(
                                    text = node.name,
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Spacer(Modifier.height(4.dp))
                                Text(
                                    text = "${node.host}:${node.port}",
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Spacer(Modifier.height(10.dp))
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    ProtocolBadge(node.protocol)
                                    LatencyText(node.latencyMs)
                                }
                            }
                        }
                    }
                }
            }
        }

        FloatingActionButton(
            onClick = { showImportSheet = true },
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(20.dp),
            containerColor = MaterialTheme.colorScheme.primary,
        ) {
            Icon(Icons.Rounded.Add, contentDescription = "导入节点")
        }
    }

    if (showImportSheet) {
        ImportNodesSheet(
            defaultGatewayUrl = settings.gatewayUrl,
            importing = importing,
            onDismiss = { showImportSheet = false },
            onImportText = { raw ->
                vm.importFromText(raw)
                showImportSheet = false
            },
            onImportUrl = { url, token ->
                vm.importFromUrl(url, token)
                showImportSheet = false
            },
        )
    }

    deleteCandidate?.let { target ->
        AlertDialog(
            onDismissRequest = { deleteCandidate = null },
            icon = { Icon(Icons.Rounded.Delete, contentDescription = null, tint = FlitRed) },
            title = { Text("删除节点") },
            text = { Text("确认删除「${target.name}」吗？") },
            confirmButton = {
                TextButton(onClick = {
                    vm.deleteNode(target.id)
                    deleteCandidate = null
                }) {
                    Text("删除", color = FlitRed)
                }
            },
            dismissButton = {
                TextButton(onClick = { deleteCandidate = null }) {
                    Text("取消")
                }
            },
        )
    }
}

@Composable
private fun LatencyText(ms: Int?) {
    val (label, color) = when {
        ms == null -> "—" to MaterialTheme.colorScheme.onSurfaceVariant
        ms < 0 -> "超时" to FlitRed
        ms < 160 -> "${ms}ms" to FlitGreen
        ms < 320 -> "${ms}ms" to FlitAmber
        else -> "${ms}ms" to FlitRed
    }
    Text(
        text = label,
        color = color,
        fontSize = 11.sp,
        fontWeight = FontWeight.SemiBold,
        fontFamily = FontFamily.Monospace,
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ImportNodesSheet(
    defaultGatewayUrl: String,
    importing: Boolean,
    onDismiss: () -> Unit,
    onImportText: (String) -> Unit,
    onImportUrl: (String, String?) -> Unit,
) {
    val clipboard = LocalClipboardManager.current
    var modeTab by remember { mutableIntStateOf(0) }
    var pasteText by remember { mutableStateOf("") }
    var subUrl by remember { mutableStateOf("") }
    var gwUrl by remember { mutableStateOf(defaultGatewayUrl) }
    var gwToken by remember { mutableStateOf("") }

    ModalBottomSheet(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp, vertical = 8.dp),
        ) {
            Text("导入节点", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(12.dp))
            TabRow(selectedTabIndex = modeTab) {
                Tab(
                    selected = modeTab == 0,
                    onClick = { modeTab = 0 },
                    text = { Text("粘贴链接") },
                    icon = { Icon(Icons.Rounded.ContentPaste, contentDescription = null, modifier = Modifier.size(18.dp)) },
                )
                Tab(
                    selected = modeTab == 1,
                    onClick = { modeTab = 1 },
                    text = { Text("订阅 URL") },
                    icon = { Icon(Icons.Rounded.Link, contentDescription = null, modifier = Modifier.size(18.dp)) },
                )
                Tab(
                    selected = modeTab == 2,
                    onClick = { modeTab = 2 },
                    text = { Text("同步 138") },
                    icon = { Icon(Icons.Rounded.Router, contentDescription = null, modifier = Modifier.size(18.dp)) },
                )
            }
            Spacer(Modifier.height(14.dp))

            when (modeTab) {
                0 -> {
                    OutlinedTextField(
                        value = pasteText,
                        onValueChange = { pasteText = it },
                        label = { Text("flit:// / vless:// / vmess:// / hy2://（可多行或 Base64）") },
                        minLines = 4,
                        maxLines = 7,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(10.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        TextButton(onClick = {
                            clipboard.getText()?.text?.let { pasteText = it }
                        }) {
                            Text("从剪贴板粘贴")
                        }
                        Button(
                            enabled = pasteText.isNotBlank() && !importing,
                            onClick = { onImportText(pasteText) },
                        ) {
                            Text("导入")
                        }
                    }
                }
                1 -> {
                    OutlinedTextField(
                        value = subUrl,
                        onValueChange = { subUrl = it },
                        label = { Text("订阅地址 https://...") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(12.dp))
                    Button(
                        modifier = Modifier.fillMaxWidth(),
                        enabled = subUrl.startsWith("http") && !importing,
                        onClick = { onImportUrl(subUrl, null) },
                    ) {
                        Text("拉取订阅")
                    }
                }
                2 -> {
                    OutlinedTextField(
                        value = gwUrl,
                        onValueChange = { gwUrl = it },
                        label = { Text("家里 Flit 网关地址（例如 http://192.168.0.138:9527）") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(
                        value = gwToken,
                        onValueChange = { gwToken = it },
                        label = { Text("Guardian Bearer Token（可选）") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(12.dp))
                    Button(
                        modifier = Modifier.fillMaxWidth(),
                        enabled = gwUrl.startsWith("http") && !importing,
                        onClick = {
                            val base = gwUrl.trim().trimEnd('/')
                            val endpoint = if (base.endsWith("/api/v1/nodes")) base else "$base/api/v1/nodes"
                            onImportUrl(endpoint, gwToken.ifBlank { null })
                        },
                    ) {
                        Text("从家里网关同步节点")
                    }
                }
            }
            Spacer(Modifier.height(24.dp))
        }
    }
}
