package qy.android.test

import android.content.Context
import android.os.Debug
import java.io.File

object DevDebugProbe {
    @Suppress("UNUSED_PARAMETER")
    fun run(context: Context): ProbeResult {
        val dbgConn = Debug.isDebuggerConnected() || Debug.waitingForDebugger()
        val tracerPid = runCatching {
            File("/proc/self/status").readLines()
                .firstOrNull { it.startsWith("TracerPid:") }
                ?.substringAfter(':')?.trim()?.toIntOrNull() ?: 0
        }.getOrDefault(0)

        val detail = buildString {
            appendLine("Debug.isDebuggerConnected=$dbgConn")
            appendLine("TracerPid=$tracerPid")
        }

        val rain = dbgConn || tracerPid > 0
        val weather = if (rain) Weather.RAIN else Weather.SUN
        val summary = if (rain) {
            "检测到调试器附加 (tracer=$tracerPid, dbg=$dbgConn)！"
        } else {
            "未检测到调试器或 Ptrace 附加 (TracerPid=0)"
        }
        return ProbeResult("dev_debug_audit", "debug", "调试器 / TracerPid 附加审计", weather, summary, detail)
    }
}
