package dev.peersudo.approver

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.input.TextFieldDecorator
import androidx.compose.foundation.text.input.TextFieldLineLimits
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp

// The app's look: a grey-white screen, white cards with hairlines, dark
// buttons and terracotta warnings. Build new parts from these.

/** Arimo and JetBrains Mono, bundled with each app; Japanese falls back to the system's font. */
internal expect val sansFamily: FontFamily
internal expect val monoFamily: FontFamily

internal object Ui {
    val screen = Color(0xFFF8F7F8)
    val card = Color.White
    val chip = Color(0xFFF8F8F8)
    val primary = Color(0xFF242424)
    val strong = Color(0xFF222222)
    val secondary = Color(0xFF777777)
    val muted = Color(0xFF888888)
    val faint = Color(0xFFAAAAAA)
    val hairline = Color(0xFFEEEEEE)
    val ring = Color(0xFFDDDDDD)
    val warn = Color(0xFFB7785B)
    val warnBg = Color(0xFFFBF6F4)
    val warnBorder = Color(0xFFE6CFC5)

    val cardShape = RoundedCornerShape(12.dp)
    val chipShape = RoundedCornerShape(8.dp)
}

private fun sans(size: Float, weight: FontWeight = FontWeight.Normal, color: Color = Ui.primary, lineHeight: Float = 1.5f, spacing: Float = 0f) =
    TextStyle(fontFamily = sansFamily, fontSize = size.sp, fontWeight = weight, color = color, lineHeight = lineHeight.em, letterSpacing = spacing.em)

private fun mono(size: Float, weight: FontWeight = FontWeight.Normal, color: Color = Ui.strong, lineHeight: Float = 1.5f, spacing: Float = 0f) =
    sans(size, weight, color, lineHeight, spacing).copy(fontFamily = monoFamily)

internal object Type {
    val navTitle = sans(15f, FontWeight.Bold, Ui.strong, spacing = -0.02f)
    val navBack = sans(14f)
    val timer = mono(12f, FontWeight.Medium, Ui.primary)
    val hostPill = sans(12f, FontWeight.Medium, Ui.secondary)
    val title = sans(22f, FontWeight.Bold, Ui.strong, lineHeight = 1.3f, spacing = -0.025f)
    val notice = sans(13f, color = Ui.secondary, lineHeight = 1.6f)
    val warning = sans(13f, FontWeight.Medium, Ui.warn, lineHeight = 1.55f)
    val sectionLabel = sans(11f, FontWeight.Bold, Ui.muted, spacing = 0.04f)
    val label = sans(12f, color = Ui.muted)
    val value = sans(13f, color = Ui.strong, lineHeight = 1.45f)
    val monoValue = mono(12.5f, lineHeight = 1.45f, spacing = -0.01f)
    val button = sans(15f, FontWeight.Bold)
    val hint = sans(11.5f, color = Ui.muted)
    val groupTitle = sans(12f, FontWeight.Bold, Ui.muted)
    val itemTitle = sans(14f, FontWeight.Bold, Ui.strong)
    val itemSub = sans(12f, color = Ui.secondary)
    val itemRight = mono(12f, color = Ui.secondary)
    val tag = sans(10.5f, FontWeight.Bold, Ui.warn)
    val status = mono(11.5f, color = Ui.muted)
    val banner = sans(13f, FontWeight.Bold, Ui.strong)
    val small = sans(12f, color = Ui.secondary)
}

/** Line icons drawn on a 24 grid with a 1.75 stroke. */
internal object Glyphs {
    val back = icon("M15 18L9 12L15 6")
    val next = icon("M9 18L15 12L9 6")
    val timer = icon(CIRCLE_9, "M12 7L12 12L15 14")
    val history = icon(CIRCLE_9, "M12 7L12 12L15 15")
    val host = icon("M5 4h14a2 2 0 0 1 2 2v8a2 2 0 0 1 -2 2h-14a2 2 0 0 1 -2 -2v-8a2 2 0 0 1 2 -2z", "M8 20L16 20", "M12 16L12 20")
    val warning = icon("M12 3L2 20h20L12 3z", "M12 9L12 14", "M11.5 17.5a0.5 0.5 0 1 0 1 0a0.5 0.5 0 1 0 -1 0")
    val lock = icon("M7 11h10a2 2 0 0 1 2 2v6a2 2 0 0 1 -2 2h-10a2 2 0 0 1 -2 -2v-6a2 2 0 0 1 2 -2z", "M8 11V7a4 4 0 0 1 8 0v4")
    val requests = icon("M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6l7-3z")
    val settings = icon(
        "M9 12a3 3 0 1 0 6 0a3 3 0 1 0 -6 0",
        "M12 3v2m0 14v2m9-9h-2M5 12H3m15.36-6.36l-1.41 1.41M7.05 16.95l-1.41 1.41m0-12.72l1.41 1.41m9.9 9.9l1.41 1.41",
    )
    val qr = icon(
        "M4 3h5a1 1 0 0 1 1 1v5a1 1 0 0 1 -1 1h-5a1 1 0 0 1 -1 -1v-5a1 1 0 0 1 1 -1z",
        "M15 3h5a1 1 0 0 1 1 1v5a1 1 0 0 1 -1 1h-5a1 1 0 0 1 -1 -1v-5a1 1 0 0 1 1 -1z",
        "M4 14h5a1 1 0 0 1 1 1v5a1 1 0 0 1 -1 1h-5a1 1 0 0 1 -1 -1v-5a1 1 0 0 1 1 -1z",
        "M14 14L14 21", "M14 17L21 17", "M21 14L21 21",
    )
}

private const val CIRCLE_9 = "M3 12a9 9 0 1 0 18 0a9 9 0 1 0 -18 0"

private fun icon(vararg paths: String) =
    ImageVector.Builder(defaultWidth = 24.dp, defaultHeight = 24.dp, viewportWidth = 24f, viewportHeight = 24f).apply {
        paths.forEach {
            addPath(
                PathParser().parsePathString(it).toNodes(),
                stroke = SolidColor(Color.Black),
                strokeLineWidth = 1.75f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            )
        }
    }.build()

@Composable
internal fun Glyph(icon: ImageVector, size: Dp, tint: Color, modifier: Modifier = Modifier) =
    Image(icon, null, modifier.size(size), colorFilter = ColorFilter.tint(tint))

/** Fades and rises into place, after [delayMillis]: how the request detail arrives. */
@Composable
internal fun Reveal(delayMillis: Int, content: @Composable () -> Unit) {
    val shown = remember { Animatable(0f) }
    LaunchedEffect(Unit) { shown.animateTo(1f, tween(360, delayMillis, CubicBezierEasing(0.22f, 1f, 0.36f, 1f))) }
    Box(Modifier.graphicsLayer { alpha = shown.value; translationY = (1 - shown.value) * 8.dp.toPx() }) { content() }
}

@Composable
internal fun Hairline() = Box(Modifier.fillMaxWidth().height(1.dp).background(Ui.hairline))

@Composable
internal fun HairlineCard(content: @Composable ColumnScope.() -> Unit) =
    Column(Modifier.fillMaxWidth().clip(Ui.cardShape).background(Ui.card).border(1.dp, Ui.hairline, Ui.cardShape), content = content)

@Composable
internal fun SectionLabel(text: String) =
    Text(text, Modifier.padding(start = 14.dp, top = 12.dp, end = 14.dp, bottom = 6.dp), style = Type.sectionLabel)

@Composable
internal fun GroupTitle(text: String) = Text(text, Modifier.padding(start = 2.dp, top = 4.dp, end = 2.dp), style = Type.groupTitle)

@Composable
internal fun Notice(text: String) = Text(text, Modifier.padding(horizontal = 2.dp), style = Type.notice)

/** One row of a card; every row but the first has a hairline above it. */
@Composable
internal fun CardRow(first: Boolean = false, content: @Composable () -> Unit) {
    if (!first) Hairline()
    Box(Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 11.dp)) { content() }
}

/** A label and its value: side by side when [inline], else stacked, with an optional [action] beside the label. */
@Composable
internal fun KvRow(label: String, first: Boolean = false, inline: Boolean = false, action: (@Composable () -> Unit)? = null, value: @Composable () -> Unit) =
    CardRow(first) {
        if (inline) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(label, style = Type.label)
                Box(Modifier.weight(1f), contentAlignment = Alignment.CenterEnd) { value() }
            }
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text(label, Modifier.weight(1f), style = Type.label)
                    action?.invoke()
                }
                value()
            }
        }
    }

@Composable
internal fun Value(text: String, mono: Boolean = false, end: Boolean = false) =
    Text(text, style = (if (mono) Type.monoValue else Type.value).copy(textAlign = if (end) TextAlign.End else TextAlign.Start))

@Composable
internal fun CodeBlock(text: String) = Text(text, Modifier.padding(top = 2.dp).fillMaxWidth().chip().padding(horizontal = 10.dp, vertical = 8.dp), style = Type.monoValue)

private fun Modifier.chip() = clip(Ui.chipShape).background(Ui.chip).border(1.dp, Ui.hairline, Ui.chipShape)

/** A text field drawn like a code block. */
@Composable
internal fun Input(state: TextFieldState, placeholder: String, mono: Boolean = true, singleLine: Boolean = true) {
    val style = if (mono) Type.monoValue else Type.value
    BasicTextField(
        state,
        Modifier.padding(top = 2.dp).fillMaxWidth(),
        textStyle = style,
        lineLimits = if (singleLine) TextFieldLineLimits.SingleLine else TextFieldLineLimits.MultiLine(maxHeightInLines = 4),
        cursorBrush = SolidColor(Ui.strong),
        decorator = TextFieldDecorator { field ->
            Box(Modifier.fillMaxWidth().chip().padding(horizontal = 10.dp, vertical = 8.dp)) {
                if (state.text.isEmpty()) Text(placeholder, style = style.copy(color = Ui.faint))
                field()
            }
        },
    )
}

@Composable
internal fun Warning(text: String) =
    Row(
        Modifier.fillMaxWidth().clip(Ui.cardShape).background(Ui.warnBg).border(1.dp, Ui.warnBorder, Ui.cardShape)
            .padding(horizontal = 14.dp, vertical = 12.dp),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Glyph(Glyphs.warning, 18.dp, Ui.warn, Modifier.padding(top = 2.dp))
        Text(text, style = Type.warning)
    }

@Composable
internal fun Tag(text: String) =
    Text(
        text,
        Modifier.clip(RoundedCornerShape(4.dp)).background(Ui.warnBg).border(1.dp, Ui.warnBorder, RoundedCornerShape(4.dp))
            .padding(horizontal = 5.dp, vertical = 1.dp),
        style = Type.tag,
    )

@Composable
internal fun HostPill(text: String) =
    Row(
        Modifier.clip(Ui.chipShape).background(Ui.card).border(1.dp, Ui.hairline, Ui.chipShape).padding(horizontal = 10.dp, vertical = 4.dp),
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Glyph(Glyphs.host, 14.dp, Ui.secondary)
        Text(text, style = Type.hostPill)
    }

/** Dark is the main action; light has a ring. [full] is the wide button of a screen, with an [icon]. */
@Composable
internal fun ActionButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    dark: Boolean = true,
    enabled: Boolean = true,
    full: Boolean = false,
    icon: ImageVector? = null,
) {
    val source = remember { MutableInteractionSource() }
    val pressed by source.collectIsPressedAsState()
    val ink = if (dark) Color.White else Ui.strong
    Row(
        modifier.height(if (full) 46.dp else 48.dp)
            .graphicsLayer {
                alpha = if (enabled) 1f else 0.4f
                if (pressed) { scaleX = 0.98f; scaleY = 0.98f }
            }
            .clip(Ui.cardShape).background(if (dark) Ui.strong else Ui.card)
            .then(if (full) Modifier else Modifier.border(1.dp, if (dark) Ui.strong else Ui.ring, Ui.cardShape))
            .clickable(source, null, enabled, role = Role.Button, onClick = onClick),
        horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        icon?.let { Glyph(it, 18.dp, ink) }
        Text(text, style = Type.button.copy(color = ink, fontSize = if (full) 14.sp else 15.sp))
    }
}

@Composable
internal fun SmallButton(text: String, onClick: () -> Unit) =
    Text(
        text,
        Modifier.clip(Ui.chipShape).border(1.dp, Ui.hairline, Ui.chipShape)
            .clickable(interactionSource = null, indication = null, role = Role.Button, onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 5.dp),
        style = Type.small,
    )

/** The title bar; the request detail adds a way back and its countdown. */
@Composable
internal fun TopBar(title: String, onBack: (() -> Unit)?, secondsLeft: Long?) =
    Column(Modifier.fillMaxWidth().background(Ui.screen).statusBarsPadding()) {
        Box(Modifier.fillMaxWidth().height(54.dp).padding(horizontal = 16.dp)) {
            onBack?.let { back ->
                val source = remember { MutableInteractionSource() }
                val pressed by source.collectIsPressedAsState()
                Row(
                    Modifier.align(Alignment.CenterStart).graphicsLayer { alpha = if (pressed) 0.65f else 1f }
                        .clickable(source, null, role = Role.Button, onClick = back)
                        .padding(top = 8.dp, end = 4.dp, bottom = 8.dp),
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Glyph(Glyphs.back, 18.dp, Ui.primary)
                    Text("要求", style = Type.navBack)
                }
            }
            Text(title, Modifier.align(Alignment.Center), style = Type.navTitle, maxLines = 1)
            secondsLeft?.let { Timer(it, Modifier.align(Alignment.CenterEnd)) }
        }
        Hairline()
    }

@Composable
private fun Timer(secondsLeft: Long, modifier: Modifier) {
    val urgent = secondsLeft <= 15
    val ink = if (urgent) Ui.warn else Ui.primary
    Row(
        modifier.clip(RoundedCornerShape(50)).background(if (urgent) Ui.warnBg else Ui.card)
            .border(1.dp, if (urgent) Ui.warnBorder else Ui.hairline, RoundedCornerShape(50))
            .padding(horizontal = 10.dp, vertical = 4.dp),
        horizontalArrangement = Arrangement.spacedBy(5.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Glyph(Glyphs.timer, 13.dp, ink)
        Text(expiry(secondsLeft), style = Type.timer.copy(color = ink))
    }
}

internal fun expiry(secondsLeft: Long) = if (secondsLeft > 0) "残り $secondsLeft 秒" else "期限切れ"

/** Reject and approve, pinned above the tabs while a request is open. */
@Composable
internal fun ActionDock(enabled: Boolean, onReject: () -> Unit, onApprove: () -> Unit) = Reveal(220) {
    Column(Modifier.fillMaxWidth().background(Ui.screen)) {
        Hairline()
        Column(Modifier.padding(horizontal = 16.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                ActionButton("拒否", onReject, Modifier.weight(1f), dark = false, enabled = enabled)
                ActionButton("承認", onApprove, Modifier.weight(1f), enabled = enabled)
            }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(5.dp, Alignment.CenterHorizontally), verticalAlignment = Alignment.CenterVertically) {
                Glyph(Glyphs.lock, 13.dp, Ui.muted)
                Text("生体認証のあとで送信されます", style = Type.hint)
            }
        }
    }
}

@Composable
internal fun TabBar(selected: Int, pending: Int, onSelect: (Int) -> Unit) =
    Column(Modifier.fillMaxWidth().background(Ui.card)) {
        Hairline()
        Row(Modifier.fillMaxWidth().height(60.dp)) {
            listOf(Glyphs.requests to "要求", Glyphs.history to "履歴", Glyphs.settings to "設定").forEachIndexed { i, (icon, label) ->
                val ink = if (i == selected) Ui.strong else Ui.faint
                Box(Modifier.weight(1f).fillMaxHeight().clickable(interactionSource = null, indication = null, role = Role.Tab) { onSelect(i) }) {
                    Column(Modifier.align(Alignment.Center), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(3.dp)) {
                        Glyph(icon, 20.dp, ink)
                        Text(label, style = sans(11f, if (i == selected) FontWeight.Bold else FontWeight.Medium, ink))
                    }
                    if (i == 0 && pending > 0) {
                        Text(
                            "$pending",
                            Modifier.align(Alignment.TopCenter).offset(x = 10.dp, y = 7.dp).defaultMinSize(minWidth = 16.dp).height(16.dp)
                                .clip(RoundedCornerShape(50)).background(Ui.strong).padding(horizontal = 4.dp),
                            style = sans(10f, FontWeight.Bold, Color.White, lineHeight = 1.6f).copy(textAlign = TextAlign.Center),
                        )
                    }
                }
            }
        }
        Spacer(Modifier.navigationBarsPadding())
    }

/** A message after an action, drawn like the cards. */
@Composable
internal fun Banner(text: String) =
    Text(
        text,
        Modifier.fillMaxWidth().clip(Ui.cardShape).background(Ui.card).border(1.dp, Ui.hairline, Ui.cardShape)
            .padding(horizontal = 14.dp, vertical = 12.dp),
        style = Type.banner,
    )
