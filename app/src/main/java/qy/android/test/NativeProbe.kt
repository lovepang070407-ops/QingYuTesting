package qy.android.test

import android.content.Context
import org.json.JSONArray

enum class Weather { SUN, CLOUD, RAIN }

data class ProbeResult(
    val id: String,
    val category: String,
    val title: String,
    val weather: Weather,
    val summary: String,
    val detail: String
)

object NativeProbe {
    init {
        System.loadLibrary("qyprobe")
    }

    @Volatile
    var stepListener: ((String) -> Unit)? = null

    @JvmStatic
    fun reportStep(step: String) {
        android.util.Log.i("QY", "STEP: $step")
        stepListener?.invoke(step)
    }

    @JvmStatic
    external fun runNativeAudit(watchUids: IntArray, dataDir: String, extDir: String, watchPath: String): String

    @JvmStatic
    external fun runNativeAuditEx(watchUids: IntArray, dataDir: String, extDir: String, watchPath: String, compatMode: Boolean): String

    @JvmStatic
    external fun runSelinuxOracle(): String

    @JvmStatic
    external fun collectSysMounts(): String

    fun collectAudit(context: Context, extraUidInput: String, extraPathInput: String = "", compatMode: Boolean = false): List<ProbeResult> {
        val watchUids = linkedSetOf<Int>()
        extraUidInput.split(',', ' ', '\n').mapNotNull { it.trim().toIntOrNull() }
            .filter { it > 0 }
            .forEach { watchUids.add(it) }

        val dataDir = context.dataDir?.absolutePath ?: ""
        val extDir = context.getExternalFilesDir(null)?.absolutePath ?: ""
        val rawJson = runNativeAuditEx(watchUids.toIntArray(), dataDir, extDir, extraPathInput.trim(), compatMode)
        val out = mutableListOf<ProbeResult>()
        val arr = JSONArray(rawJson)
        for (i in 0 until arr.length()) {
            val o = arr.getJSONObject(i)
            val w = when (o.optString("weather")) {
                "RAIN" -> Weather.RAIN
                "CLOUD" -> Weather.CLOUD
                else -> Weather.SUN
            }
            out.add(
                ProbeResult(
                    id = o.optString("id"),
                    category = o.optString("category"),
                    title = o.optString("title"),
                    weather = w,
                    summary = o.optString("summary"),
                    detail = o.optString("detail")
                )
            )
        }
        reportStep("cross_proc / app_zygote")
        out.addAll(CrossProcessProbe.runAll(context))
        reportStep("key_attestation")
        out.add(KeyAttestationProbe.run())
        reportStep("art_java_integrity")
        out.add(ArtProbe.run(context))
        reportStep("dev_debug_audit")
        out.add(DevDebugProbe.run(context))
        return out
    }
}
