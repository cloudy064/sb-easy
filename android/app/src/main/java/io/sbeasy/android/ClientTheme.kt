package io.sbeasy.android

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

private val Day = lightColorScheme(
    primary = Color(0xFF365CF5), onPrimary = Color.White,
    primaryContainer = Color(0xFFEAF0FF), onPrimaryContainer = Color(0xFF2244C4),
    secondary = Color(0xFF3260A0), secondaryContainer = Color(0xFFE7EDFA),
    tertiary = Color(0xFF087758), tertiaryContainer = Color(0xFFDCF8EE),
    background = Color(0xFFF5F7FB), onBackground = Color(0xFF13233E),
    surface = Color.White, onSurface = Color(0xFF13233E),
    surfaceVariant = Color(0xFFEDF2FA), onSurfaceVariant = Color(0xFF566780),
    surfaceContainerLowest = Color.White, surfaceContainerLow = Color.White,
    surfaceContainer = Color(0xFFF5F7FB), surfaceContainerHigh = Color(0xFFF0F4FB),
    surfaceContainerHighest = Color(0xFFE7EDFA), surfaceTint = Color(0xFF365CF5),
    outline = Color(0xFF8493AB), outlineVariant = Color(0xFFE0E7F1),
    error = Color(0xFFB32D40), errorContainer = Color(0xFFFFEBEE),
)

private val Night = darkColorScheme(
    primary = Color(0xFFADC1FF), onPrimary = Color(0xFF102963),
    primaryContainer = Color(0xFF203A6A), onPrimaryContainer = Color(0xFFC9D6FF),
    secondary = Color(0xFFB5D1FF), secondaryContainer = Color(0xFF24364F),
    tertiary = Color(0xFF72DBBA), tertiaryContainer = Color(0xFF173F39),
    background = Color(0xFF0D1524), onBackground = Color(0xFFECF2FF),
    surface = Color(0xFF162235), onSurface = Color(0xFFECF2FF),
    surfaceVariant = Color(0xFF202F46), onSurfaceVariant = Color(0xFFAFBED3),
    surfaceContainerLowest = Color(0xFF0B1320), surfaceContainerLow = Color(0xFF162235),
    surfaceContainer = Color(0xFF1E2A40), surfaceContainerHigh = Color(0xFF22324D),
    surfaceContainerHighest = Color(0xFF2E415D), surfaceTint = Color(0xFFADC1FF),
    outline = Color(0xFF8798B4), outlineVariant = Color(0xFF2B3C55),
    error = Color(0xFFFFAAB3), errorContainer = Color(0xFF502232),
)

@Composable
internal fun ClientTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = if (isSystemInDarkTheme()) Night else Day,
        shapes = Shapes(
            small = RoundedCornerShape(10.dp),
            medium = RoundedCornerShape(16.dp),
            large = RoundedCornerShape(20.dp),
        ),
        content = content,
    )
}

internal val Background @Composable get() = MaterialTheme.colorScheme.background
internal val SurfaceColor @Composable get() = MaterialTheme.colorScheme.surface
internal val SurfaceRaised @Composable get() = MaterialTheme.colorScheme.surfaceVariant
internal val Ink @Composable get() = MaterialTheme.colorScheme.onSurface
internal val Muted @Composable get() = MaterialTheme.colorScheme.onSurfaceVariant
internal val Line @Composable get() = MaterialTheme.colorScheme.outlineVariant
internal val Accent @Composable get() = MaterialTheme.colorScheme.primary
internal val AccentDark @Composable get() = MaterialTheme.colorScheme.onPrimaryContainer
internal val AccentSoft @Composable get() = MaterialTheme.colorScheme.primaryContainer
internal val Danger @Composable get() = MaterialTheme.colorScheme.error
internal val Warn @Composable get() = if (isSystemInDarkTheme()) Color(0xFFFFC875) else Color(0xFF955400)
internal val CodeBackground = Color(0xFF0E1B30)

internal enum class Glyph(val path: String) {
    Home("M3 10 L12 3 L21 10 V19 Q21 21 19 21 H15 V14 H9 V21 H5 Q3 21 3 19 Z"),
    Route("M8 5 H16 Q21 5 21 9 Q21 12 16 12 H8 Q3 12 3 16 Q3 19 8 19 H16 M2 5 A3 3 0 1 0 8 5 A3 3 0 1 0 2 5 M16 19 A3 3 0 1 0 22 19 A3 3 0 1 0 16 19"),
    Feeds("M3 5 H21 V19 H3 Z M7 9 H17 M7 13 H13 M8 2 V5 M16 2 V5"),
    Pulse("M2 12 H7 L10 4 L14 20 L17 12 H22"),
    Settings("M3 7 H6 M12 7 H21 M3 17 H12 M18 17 H21 M6 7 A3 3 0 1 0 12 7 A3 3 0 1 0 6 7 M12 17 A3 3 0 1 0 18 17 A3 3 0 1 0 12 17"),
    Arrow("M9 5 L16 12 L9 19"),
    Power("M12 2 V11 M6.5 5.8 A8.5 8.5 0 1 0 17.5 5.8"),
    Download("M12 3 V20 M5 13 L12 20 L19 13"),
    Upload("M12 21 V4 M5 11 L12 4 L19 11"),
    Refresh("M20 4 V10 H14 M4 20 V14 H10 M20 10 A8.2 8.2 0 0 0 5 7 M4 14 A8.2 8.2 0 0 0 19 17"),
    Scan("M3 8 V3 H8 M16 3 H21 V8 M21 16 V21 H16 M8 21 H3 V16 M3 12 H21"),
    Picture("M3 4 H21 V20 H3 Z M3 17 L9 11 L14 16 L17 13 L21 17 M14 8 H15"),
}

// Icons inherit their accessible label from the accompanying text or button.
@Composable
internal fun Symbol(icon: Glyph, tint: Color = Accent, size: Dp = 22.dp) {
    val path = remember(icon) { PathParser().parsePathString(icon.path).toPath() }
    Canvas(Modifier.size(size)) {
        scale(this.size.width / 24f, pivot = Offset.Zero) {
            drawPath(path, tint, style = Stroke(1.85f, cap = StrokeCap.Round, join = StrokeJoin.Round))
        }
    }
}

@Composable
internal fun BrandMark(size: Dp = 36.dp) {
    Image(
        painter = painterResource(R.drawable.ic_launcher_foreground),
        contentDescription = null,
        // Undo the extra safe-area inset required by adaptive launcher icons.
        modifier = Modifier.size(size).background(Color(0xFF365CF5), RoundedCornerShape(28)).scale(48f / 36f),
    )
}
