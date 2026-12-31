package im.wwa.flit.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Dashboard
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Lan
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import im.wwa.flit.ui.screens.ConnectionsScreen
import im.wwa.flit.ui.screens.DashboardScreen
import im.wwa.flit.ui.screens.ProxiesScreen
import im.wwa.flit.ui.screens.SettingsScreen
import im.wwa.flit.ui.theme.FlitTheme

@Composable
fun FlitApp(
    vm: FlitViewModel,
    onRequestStartVpn: () -> Unit,
    onRequestStopVpn: () -> Unit,
) {
    val settings by vm.settings.collectAsState()
    val toast by vm.toastMessage.collectAsState()
    val vpnError by vm.vpnError.collectAsState()
    val snackbarHost = remember { SnackbarHostState() }
    var tab by rememberSaveable { mutableIntStateOf(0) }

    LaunchedEffect(toast) {
        if (!toast.isNullOrBlank()) {
            snackbarHost.showSnackbar(toast!!)
            vm.clearToast()
        }
    }
    LaunchedEffect(vpnError) {
        if (!vpnError.isNullOrBlank()) {
            snackbarHost.showSnackbar(vpnError!!)
            vm.clearVpnError()
        }
    }

    FlitTheme(
        darkMode = settings.darkMode,
        dynamicColor = settings.dynamicColor,
    ) {
        Scaffold(
            snackbarHost = { SnackbarHost(snackbarHost) },
            bottomBar = {
                NavigationBar {
                    NavigationBarItem(
                        selected = tab == 0,
                        onClick = { tab = 0 },
                        icon = { Icon(Icons.Rounded.Dashboard, contentDescription = "仪表盘") },
                        label = { Text("仪表盘") },
                    )
                    NavigationBarItem(
                        selected = tab == 1,
                        onClick = { tab = 1 },
                        icon = { Icon(Icons.Rounded.Dns, contentDescription = "节点") },
                        label = { Text("节点") },
                    )
                    NavigationBarItem(
                        selected = tab == 2,
                        onClick = { tab = 2 },
                        icon = { Icon(Icons.Rounded.Lan, contentDescription = "连接") },
                        label = { Text("连接") },
                    )
                    NavigationBarItem(
                        selected = tab == 3,
                        onClick = { tab = 3 },
                        icon = { Icon(Icons.Rounded.Settings, contentDescription = "设置") },
                        label = { Text("设置") },
                    )
                }
            },
        ) { innerPadding ->
            Box(modifier = Modifier.padding(innerPadding)) {
                when (tab) {
                    0 -> DashboardScreen(
                        vm = vm,
                        onToggleVpn = { running ->
                            if (running) onRequestStopVpn() else onRequestStartVpn()
                        },
                        onGoProxies = { tab = 1 },
                        onGoSettings = { tab = 3 },
                    )
                    1 -> ProxiesScreen(vm = vm)
                    2 -> ConnectionsScreen(vm = vm)
                    3 -> SettingsScreen(vm = vm)
                }
            }
        }
    }
}
