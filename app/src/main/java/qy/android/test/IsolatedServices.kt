package qy.android.test

import android.app.Service
import android.app.ZygotePreload
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.ApplicationInfo
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import androidx.annotation.RequiresApi
import org.json.JSONObject
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

@RequiresApi(Build.VERSION_CODES.Q)
class AppZygotePreload : ZygotePreload {
    override fun doPreload(appInfo: ApplicationInfo) {
        runCatching {
            System.loadLibrary("qyprobe")
        }.onFailure {
            runCatching { System.load("${appInfo.nativeLibraryDir}/libqyprobe.so") }
        }
        preloadOracleJson = runCatching { NativeProbe.runSelinuxOracle() }.getOrDefault("")
        preloadMounts = runCatching { NativeProbe.collectSysMounts() }.getOrDefault("")
    }

    companion object {
        @Volatile
        var preloadOracleJson: String = ""

        @Volatile
        var preloadMounts: String = ""
    }
}

class AppZygoteAuditService : Service() {
    private val messenger = Messenger(object : Handler(Looper.getMainLooper()) {
        override fun handleMessage(msg: Message) {
            val replyTo = msg.replyTo ?: return
            val data = Bundle().apply {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    putString("preloadOracle", AppZygotePreload.preloadOracleJson)
                    putString("preloadMounts", AppZygotePreload.preloadMounts)
                }
                putString("svcOracle", runCatching { NativeProbe.runSelinuxOracle() }.getOrDefault(""))
                putString("svcMounts", runCatching { NativeProbe.collectSysMounts() }.getOrDefault(""))
            }
            val resp = Message.obtain(null, 1).apply { this.data = data }
            runCatching { replyTo.send(resp) }
        }
    })

    override fun onBind(intent: Intent?): IBinder = messenger.binder
}

class IsolatedAuditService : Service() {
    private val messenger = Messenger(object : Handler(Looper.getMainLooper()) {
        override fun handleMessage(msg: Message) {
            val replyTo = msg.replyTo ?: return
            val data = Bundle().apply {
                putString("isoMounts", runCatching { NativeProbe.collectSysMounts() }.getOrDefault(""))
                putString("isoAudit", runCatching { NativeProbe.runNativeAudit(IntArray(0), "", "", "") }.getOrDefault(""))
            }
            val resp = Message.obtain(null, 2).apply { this.data = data }
            runCatching { replyTo.send(resp) }
        }
    })

    override fun onBind(intent: Intent?): IBinder = messenger.binder
}

object CrossProcessProbe {
    private fun queryService(context: Context, cls: Class<*>, timeoutMs: Long = 10000L): Bundle? {
        val latch = CountDownLatch(1)
        var result: Bundle? = null
        val handler = object : Handler(Looper.getMainLooper()) {
            override fun handleMessage(msg: Message) {
                result = msg.data
                latch.countDown()
            }
        }
        val replyMessenger = Messenger(handler)
        val conn = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                val remote = Messenger(service)
                val req = Message.obtain(null, 0).apply { replyTo = replyMessenger }
                runCatching { remote.send(req) }.onFailure { latch.countDown() }
            }

            override fun onServiceDisconnected(name: ComponentName?) {
                latch.countDown()
            }
        }
        return try {
            val bound = context.bindService(Intent(context, cls), conn, Context.BIND_AUTO_CREATE)
            if (!bound) return null
            latch.await(timeoutMs, TimeUnit.MILLISECONDS)
            result
        } catch (_: Exception) {
            null
        } finally {
            runCatching { context.unbindService(conn) }
        }
    }

    fun runAll(context: Context): List<ProbeResult> {
        val out = mutableListOf<ProbeResult>()
        val mainMounts = runCatching { NativeProbe.collectSysMounts() }.getOrDefault("")
        val isoBundle = queryService(context, IsolatedAuditService::class.java)
        val azBundle = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            queryService(context, AppZygoteAuditService::class.java)
                ?: queryService(context, AppZygoteAuditService::class.java, 12000L)
        } else null

        // 1. app_zygote SELinux Oracle 结果
        val preJson = azBundle?.getString("preloadOracle").orEmpty()
        if (preJson.isNotEmpty()) {
            runCatching {
                val o = JSONObject(preJson)
                val w = when (o.optString("weather")) {
                    "RAIN" -> Weather.RAIN
                    "CLOUD" -> Weather.CLOUD
                    else -> Weather.SUN
                }
                out.add(
                    ProbeResult(
                        id = "app_zygote_selinux",
                        category = "selinux",
                        title = "AppZygote SELinux Oracle (u:r:app_zygote)",
                        weather = w,
                        summary = o.optString("summary"),
                        detail = o.optString("detail")
                    )
                )
            }
        } else {
            out.add(
                ProbeResult(
                    id = "app_zygote_selinux",
                    category = "selinux",
                    title = "AppZygote SELinux Oracle (u:r:app_zygote)",
                    weather = Weather.CLOUD,
                    summary = "未能绑定或获取 AppZygote 预加载结果",
                    detail = "azBundle=${azBundle != null}, preJsonLen=${preJson.length}"
                )
            )
        }

        // 2. 多进程系统挂载交叉视图比对
        val isoMounts = isoBundle?.getString("isoMounts").orEmpty()
        val preMounts = azBundle?.getString("preloadMounts").orEmpty()
        val svcMounts = azBundle?.getString("svcMounts").orEmpty()

        val mainSet = mainMounts.lines().filter { it.isNotBlank() }.toSet()
        val isoSet = isoMounts.lines().filter { it.isNotBlank() }.toSet()
        val preSet = preMounts.lines().filter { it.isNotBlank() }.toSet()

        val extraInIso = isoSet - mainSet
        val extraInPre = preSet - mainSet
        val susInAny = (mainSet + isoSet + preSet).filter {
            "/data/adb" in it || "magisk" in it || "kernelsu" in it || "apatch" in it || "lowerdir=/data/" in it
        }

        val detail = buildString {
            appendLine("系统挂载数: Main=${mainSet.size} · Isolated=${isoSet.size} · AppZygote=${preSet.size} · AzChild=${svcMounts.lines().count { it.isNotBlank() }}")
            if (extraInIso.isNotEmpty()) {
                appendLine("\n[Isolated 多出系统挂载]")
                extraInIso.forEach { appendLine("  $it") }
            }
            if (extraInPre.isNotEmpty()) {
                appendLine("\n[AppZygote 多出系统挂载]")
                extraInPre.forEach { appendLine("  $it") }
            }
            if (susInAny.isNotEmpty()) {
                appendLine("\n[任一进程命中可疑关键字]")
                susInAny.forEach { appendLine("  $it") }
            }
        }
        val missingView = isoSet.isEmpty() || (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && preSet.isEmpty())
        val weather = when {
            susInAny.isNotEmpty() -> Weather.RAIN
            extraInIso.isNotEmpty() || extraInPre.isNotEmpty() || missingView -> Weather.CLOUD
            else -> Weather.SUN
        }
        val summary = when {
            susInAny.isNotEmpty() -> "在隔离/Zygote 进程发现 ${susInAny.size} 条可疑挂载痕迹！"
            missingView -> "部分隔离进程挂载视图采集失败/超时 (Main=${mainSet.size}, Iso=${isoSet.size}, Az=${preSet.size})"
            weather == Weather.CLOUD -> "隔离/Zygote 与主进程系统挂载视图不一致 (iso+${extraInIso.size}, az+${extraInPre.size})"
            else -> "Main(${mainSet.size}) / Isolated(${isoSet.size}) / AppZygote(${preSet.size}) 系统挂载完全一致"
        }
        out.add(ProbeResult("cross_proc_mounts", "mount", "多进程系统挂载交叉视图", weather, summary, detail))

        return out
    }
}
