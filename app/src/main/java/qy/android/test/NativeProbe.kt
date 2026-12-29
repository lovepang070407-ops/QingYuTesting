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

    @JvmStatic
    external fun runNativeAudit(watchUids: IntArray, dataDir: String, extDir: String): String

    @JvmStatic
    external fun runSelinuxOracle(): String

    @JvmStatic
    external fun collectSysMounts(): String

    fun collectAudit(context: Context, extraUidInput: String): List<ProbeResult> {
        val watchUids = linkedSetOf<Int>()
        extraUidInput.split(',', ' ', '\n').mapNotNull { it.trim().toIntOrNull() }
            .filter { it > 0 }
            .forEach { watchUids.add(it) }

        val dataDir = context.dataDir?.absolutePath ?: ""
        val extDir = context.getExternalFilesDir(null)?.absolutePath ?: ""
        val rawJson = runNativeAudit(watchUids.toIntArray(), dataDir, extDir)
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
        out.addAll(CrossProcessProbe.runAll(context))
        out.add(KeyAttestationProbe.run())
        out.add(ArtProbe.run(context))
        return out
    }
}
