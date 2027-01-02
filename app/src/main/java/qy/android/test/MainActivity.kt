package qy.android.test

import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private val QingYuScheme = darkColorScheme(
    primary = Color(0xFF80CBC4),
    onPrimary = Color(0xFF003733),
    primaryContainer = Color(0xFF173B39),
    background = Color(0xFF0F1216),
    surface = Color(0xFF171B21),
    surfaceVariant = Color(0xFF21262E),
    onBackground = Color(0xFFE6E9EF),
    onSurface = Color(0xFFE6E9EF)
)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            MaterialTheme(colorScheme = QingYuScheme) {
                Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                    QingYuScreen()
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun QingYuScreen() {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()

    var results by remember { mutableStateOf<List<ProbeResult>>(emptyList()) }
    var running by remember { mutableStateOf(false) }
    var activeStep by remember { mutableStateOf("") }
    var extraUidInput by remember { mutableStateOf("") }
    var extraPathInput by remember { mutableStateOf("") }
    var expandedIds by remember { mutableStateOf(setOf<String>()) }
    var compatSdkMode by remember { mutableStateOf(false) }

    fun runAudit() {
        if (running) return
        scope.launch {
            running = true
            activeStep = "init"
            NativeProbe.stepListener = { s -> scope.launch(Dispatchers.Main) { activeStep = s } }
            try {
                results = withContext(Dispatchers.IO) {
                    NativeProbe.collectAudit(context, extraUidInput, extraPathInput, compatSdkMode)
                }
            } finally {
                NativeProbe.stepListener = null
                activeStep = ""
                running = false
            }
        }
    }

    LaunchedEffect(Unit) { runAudit() }

    val rainCount = results.count { it.weather == Weather.RAIN }
    val cloudCount = results.count { it.weather == Weather.CLOUD }
    val sunCount = results.count { it.weather == Weather.SUN }
    val orderedResults = remember(results) {
        results.sortedBy {
            when (it.weather) {
                Weather.RAIN -> 0
                Weather.CLOUD -> 1
                Weather.SUN -> 2
            }
        }
    }

    val overallWeather = when {
        rainCount > 0 -> Weather.RAIN
        cloudCount > 0 -> Weather.CLOUD
        else -> Weather.SUN
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("晴雨测试 QingYu", fontWeight = FontWeight.SemiBold)
                        Text(
                            "Android ${Build.VERSION.RELEASE} (${Build.SUPPORTED_ABIS.firstOrNull() ?: ""})",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.65f)
                        )
                    }
                },
                actions = {
                    IconButton(
                        enabled = results.isNotEmpty(),
                        onClick = {
                            val report = buildString {
                                appendLine("# 晴雨测试报告")
                                appendLine("- 设备: ${Build.MANUFACTURER} ${Build.MODEL} (${Build.DEVICE})")
                                appendLine("- 系统: Android ${Build.VERSION.RELEASE} / SDK ${Build.VERSION.SDK_INT}")
                                appendLine("- 汇总: 晴=$sunCount 阴=$cloudCount 雨=$rainCount")
                                appendLine()
                                orderedResults.forEach {
                                    appendLine("## [${it.weather}] ${it.title} (${it.id})")
                                    appendLine("- 结论: ${it.summary}")
                                    appendLine("```text")
                                    appendLine(it.detail.trim())
                                    appendLine("```")
                                    appendLine()
                                }
                            }
                            clipboard.setText(AnnotatedString(report))
                            Toast.makeText(context, "已复制检测报告", Toast.LENGTH_SHORT).show()
                        }
                    ) {
                        Icon(Icons.Rounded.ContentCopy, contentDescription = "复制报告")
                    }
                    IconButton(enabled = !running, onClick = { runAudit() }) {
                        Icon(Icons.Rounded.Refresh, contentDescription = "重新检测")
                    }
                }
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            val bannerColor = when (overallWeather) {
                Weather.SUN -> Color(0xFF173A2C)
                Weather.CLOUD -> Color(0xFF3C3016)
                Weather.RAIN -> Color(0xFF471F24)
            }
            val bannerIcon = when (overallWeather) {
                Weather.SUN -> Icons.Rounded.WbSunny
                Weather.CLOUD -> Icons.Rounded.WbCloudy
                Weather.RAIN -> Icons.Rounded.Thunderstorm
            }
            val bannerTitle = when (overallWeather) {
                Weather.SUN -> "今日晴朗 · 未发现明显破绽"
                Weather.CLOUD -> "今日多云 · 发现 $cloudCount 处可疑迹象"
                Weather.RAIN -> "今日有雨 · 命中 $rainCount 项明确破绽"
            }

            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = bannerColor)
            ) {
                Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Icon(bannerIcon, contentDescription = null, modifier = Modifier.size(34.dp))
                        Column {
                            Text(bannerTitle, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                            Text(
                                "晴 $sunCount · 阴 $cloudCount · 雨 $rainCount   (裸 svc #0 + 沙盒校验)",
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                    }
                    if (running) {
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                        if (activeStep.isNotEmpty()) {
                            Text("正在检测: $activeStep", style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
                        }
                    }
                }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(
                    selected = !compatSdkMode,
                    onClick = { if (compatSdkMode) { compatSdkMode = false; runAudit() } },
                    label = { Text("严格裸机模式") }
                )
                FilterChip(
                    selected = compatSdkMode,
                    onClick = { if (!compatSdkMode) { compatSdkMode = true; runAudit() } },
                    label = { Text("兼容商业SDK") }
                )
            }

            OutlinedTextField(
                value = extraUidInput,
                onValueChange = { extraUidInput = it },
                singleLine = true,
                label = { Text("附加测试 UID（可选，逗号分隔，测 hide_uids）") },
                placeholder = { Text("例如 10314") },
                trailingIcon = {
                    IconButton(enabled = !running, onClick = { runAudit() }) {
                        Icon(Icons.Rounded.PlayArrow, contentDescription = "运行")
                    }
                },
                modifier = Modifier.fillMaxWidth()
            )

            OutlinedTextField(
                value = extraPathInput,
                onValueChange = { extraPathInput = it },
                singleLine = true,
                label = { Text("附加 VFS 测试路径（可选，测 p420 / statfs）") },
                placeholder = { Text("例如 /system/etc/hosts") },
                trailingIcon = {
                    IconButton(enabled = !running, onClick = { runAudit() }) {
                        Icon(Icons.Rounded.PlayArrow, contentDescription = "运行")
                    }
                },
                modifier = Modifier.fillMaxWidth()
            )

            orderedResults.forEach { item ->
                val expanded = expandedIds.contains(item.id)
                val (badgeBg, badgeFg, badgeLabel) = when (item.weather) {
                    Weather.SUN -> Triple(Color(0xFF1B3A2B), Color(0xFFA5D6A7), "晴")
                    Weather.CLOUD -> Triple(Color(0xFF3E3018), Color(0xFFFFD54F), "阴")
                    Weather.RAIN -> Triple(Color(0xFF4A2226), Color(0xFFEF9A9A), "雨")
                }

                Card(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable {
                            expandedIds = if (expanded) expandedIds - item.id else expandedIds + item.id
                        },
                    shape = RoundedCornerShape(16.dp)
                ) {
                    Column(modifier = Modifier.padding(15.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                item.title,
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier.weight(1f).padding(end = 8.dp)
                            )
                            Surface(color = badgeBg, shape = RoundedCornerShape(6.dp)) {
                                Text(
                                    badgeLabel,
                                    color = badgeFg,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold,
                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp)
                                )
                            }
                        }
                        Text(
                            item.summary,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.8f)
                        )
                        AnimatedVisibility(visible = expanded) {
                            Surface(
                                color = Color(0xFF0B0D10),
                                shape = RoundedCornerShape(10.dp),
                                modifier = Modifier.fillMaxWidth().padding(top = 6.dp)
                            ) {
                                SelectionContainer {
                                    Text(
                                        item.detail.trim(),
                                        fontFamily = FontFamily.Monospace,
                                        fontSize = 11.sp,
                                        lineHeight = 15.sp,
                                        color = Color(0xFFD6DCE5),
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .horizontalScroll(rememberScrollState())
                                            .padding(10.dp)
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
