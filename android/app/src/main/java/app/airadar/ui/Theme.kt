package app.airadar.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.Typography
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.airadar.R

/* Same components and layout as Realify; brand colour is red instead of Realify's blue. */
val Bg = Color(0xFFF4F6F5)
val Surface = Color(0xFFFFFFFF)
val Ink = Color(0xFF111815)
val Muted = Color(0xFF69736E)
val Brand = Color(0xFFC62832)
val Brand2 = Color(0xFFE5484D)
val BrandDeep = Color(0xFF8C1A22)
val PaleBrand = Color(0xFFFDE9EA)
val SignalGreen = Color(0xFF0E6B47)
val PaleSignalGreen = Color(0xFFE5F4EC)
val Orange = Color(0xFFB0551A)
val PaleOrange = Color(0xFFFDEBDD)
val Red = Color(0xFFB64A3A)
val PaleRed = Color(0xFFFFECE8)
val Border = Color(0xFFE1E7E3)
val Neutral = Color(0xFFF2F4F3)

private val Colors = lightColorScheme(
    primary = Brand, onPrimary = Color.White,
    background = Bg, onBackground = Ink,
    surface = Surface, onSurface = Ink,
    outline = Border, error = Red,
)

private val Type = Typography(
    bodyLarge = TextStyle(fontSize = 15.sp, lineHeight = 21.sp),
    bodyMedium = TextStyle(fontSize = 13.sp, lineHeight = 18.sp),
    bodySmall = TextStyle(fontSize = 11.sp, lineHeight = 16.sp),
    titleLarge = TextStyle(fontSize = 23.sp, lineHeight = 28.sp, fontWeight = FontWeight.Black),
    titleMedium = TextStyle(fontSize = 18.sp, lineHeight = 23.sp, fontWeight = FontWeight.Bold),
)

@Composable
fun RadarTheme(content: @Composable () -> Unit) =
    MaterialTheme(colorScheme = Colors, typography = Type, content = content)

/** App logo: radar glyph on the brand-red gradient. */
@Composable
fun Logo(size: Dp = 40.dp) {
    Box(
        Modifier
            .size(size)
            .clip(RoundedCornerShape(size * 0.28f))
            .background(Brush.linearGradient(listOf(Brand2, BrandDeep))),
        contentAlignment = Alignment.Center,
    ) {
        Image(
            painterResource(R.drawable.ic_radar),
            contentDescription = "AI Radar",
            modifier = Modifier.size(size * 0.66f),
            colorFilter = ColorFilter.tint(Color.White),
        )
    }
}

@Composable
fun Card(modifier: Modifier = Modifier, bg: Color = Surface, border: Color = Border, content: @Composable ColumnScope.() -> Unit) {
    Column(
        modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(bg)
            .border(1.dp, border, RoundedCornerShape(14.dp))
            .padding(16.dp),
        content = content,
    )
}

@Composable
fun SectionTitle(text: String) {
    Text(
        text.uppercase(),
        color = Muted,
        fontSize = 11.sp,
        fontWeight = FontWeight.Bold,
        letterSpacing = 0.8.sp,
        modifier = Modifier.padding(start = 4.dp, top = 18.dp, bottom = 8.dp),
    )
}

@Composable
fun Chip(text: String, fg: Color, bg: Color) {
    Box(
        Modifier
            .clip(RoundedCornerShape(50))
            .background(bg)
            .padding(horizontal = 9.dp, vertical = 4.dp),
    ) {
        Text(text, color = fg, fontSize = 11.sp, fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
fun Divider() {
    Box(Modifier.fillMaxWidth().height(1.dp).background(Border))
}
