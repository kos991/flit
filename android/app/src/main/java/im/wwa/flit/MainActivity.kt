package im.wwa.flit

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.core.content.ContextCompat
import im.wwa.flit.ui.FlitApp
import im.wwa.flit.ui.FlitViewModel
import im.wwa.flit.vpn.FlitVpnService

class MainActivity : ComponentActivity() {
    private val vm: FlitViewModel by viewModels()

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            FlitVpnService.start(applicationContext)
        } else {
            vm.postToast("未授予 VPN 权限，无法启动代理")
        }
    }

    private val notifPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* optional notification permission */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
            ) {
                notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
        setContent {
            FlitApp(
                vm = vm,
                onRequestStartVpn = { requestStartVpn() },
                onRequestStopVpn = { FlitVpnService.stop(applicationContext) },
            )
        }
    }

    private fun requestStartVpn() {
        val prep: Intent? = VpnService.prepare(this)
        if (prep != null) {
            vpnPermissionLauncher.launch(prep)
        } else {
            FlitVpnService.start(applicationContext)
        }
    }
}
