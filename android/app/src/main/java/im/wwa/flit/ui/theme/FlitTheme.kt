package im.wwa.flit.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext

val FlitCyan = Color(0xFF38BDF8)
val FlitBlue = Color(0xFF3B82F6)
val FlitGreen = Color(0xFF10B981)
val FlitAmber = Color(0xFFF59E0B)
val FlitRed = Color(0xFFEF4444)
val FlitPurple = Color(0xFFA78BFA)

private val DarkPalette = darkColorScheme(
    primary = Color(0xFF38BDF8),
    onPrimary = Color(0xFF06131F),
    primaryContainer = Color(0xFF132D46),
    onPrimaryContainer = Color(0xFFBAE6FD),
    secondary = Color(0xFF818CF8),
    onSecondary = Color(0xFF0F172A),
    secondaryContainer = Color(0xFF1E293B),
    onSecondaryContainer = Color(0xFFE2E8F0),
    tertiary = Color(0xFF10B981),
    background = Color(0xFF0B101A),
    onBackground = Color(0xFFF1F5F9),
    surface = Color(0xFF0F1623),
    onSurface = Color(0xFFF1F5F9),
    surfaceVariant = Color(0xFF172133),
    onSurfaceVariant = Color(0xFF94A3B8),
    outline = Color(0xFF26334A),
    outlineVariant = Color(0xFF1C273A),
    error = Color(0xFFEF4444),
)

private val LightPalette = lightColorScheme(
    primary = Color(0xFF0284C7),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFE0F2FE),
    onPrimaryContainer = Color(0xFF0C4A6E),
    secondary = Color(0xFF4F46E5),
    secondaryContainer = Color(0xFFEFF6FF),
    onSecondaryContainer = Color(0xFF1E293B),
    tertiary = Color(0xFF059669),
    background = Color(0xFFF4F7FB),
    onBackground = Color(0xFF0F172A),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF0F172A),
    surfaceVariant = Color(0xFFEBF0F7),
    onSurfaceVariant = Color(0xFF475569),
    outline = Color(0xFFCBD5E1),
    outlineVariant = Color(0xFFE2E8F0),
    error = Color(0xFFDC2626),
)

@Composable
fun FlitTheme(
    darkMode: String = "dark",
    dynamicColor: Boolean = false,
    content: @Composable () -> Unit,
) {
    val isDark = when (darkMode) {
        "light" -> false
        "system" -> isSystemInDarkTheme()
        else -> true
    }
    val context = LocalContext.current
    val scheme = when {
        dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            if (isDark) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        isDark -> DarkPalette
        else -> LightPalette
    }
    MaterialTheme(
        colorScheme = scheme,
        content = content,
    )
}
