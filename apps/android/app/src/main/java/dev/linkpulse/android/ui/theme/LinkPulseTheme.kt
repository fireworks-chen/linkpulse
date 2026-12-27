package dev.linkpulse.android.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

// Color palette aligned with LinkPulse desktop tokens (`apps/desktop/src/base.css`)
private val LightColors = lightColorScheme(
    primary = Color(0xFF076BD6),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFD5E6FC),
    onPrimaryContainer = Color(0xFF005CBE),
    secondary = Color(0xFF21934C),
    onSecondary = Color(0xFFFFFFFF),
    error = Color(0xFFC73129),
    onError = Color(0xFFFFFFFF),
    background = Color(0xFFF7F8FC),
    onBackground = Color(0xFF20222A),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF20222A),
    surfaceVariant = Color(0xFFEBEEF3),
    onSurfaceVariant = Color(0xFF636671),
    outline = Color(0xFFDCDEE4)
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF62AFFF),
    onPrimary = Color(0xFF0B2545),
    primaryContainer = Color(0xFF254A75),
    onPrimaryContainer = Color(0xFFCCE5FF),
    secondary = Color(0xFF41D780),
    onSecondary = Color(0xFF09321A),
    error = Color(0xFFFF827C),
    onError = Color(0xFF4A1210),
    background = Color(0xFF1D1E22),
    onBackground = Color(0xFFF0F1F5),
    surface = Color(0xFF27282D),
    onSurface = Color(0xFFF0F1F5),
    surfaceVariant = Color(0xFF34363C),
    onSurfaceVariant = Color(0xFFAEAFB8),
    outline = Color(0xFF3C3E46)
)

@Composable
fun LinkPulseTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        content = content
    )
}
