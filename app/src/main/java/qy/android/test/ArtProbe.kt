package qy.android.test

import android.content.ContentResolver
import android.content.Context
import android.os.Build
import android.provider.Settings
import java.io.File
import java.lang.reflect.Modifier
import java.security.MessageDigest

object ArtProbe {
    fun run(context: Context): ProbeResult {
        var rain = 0
        var cloud = 0
        val log = StringBuilder()

        // 1. ClassLoader 链路扫描
        val loaderChain = mutableListOf<String>()
        var cl: ClassLoader? = ArtProbe::class.java.classLoader
        while (cl != null) {
            val desc = cl.toString()
            loaderChain.add(desc)
            val low = desc.lowercase()
            if ("xposed" in low || "lsposed" in low || "lspd" in low || "edxposed" in low || "inmemorydex" in low) {
                rain++
                log.appendLine("[异常ClassLoader] $desc")
            }
            cl = cl.parent
        }
        log.appendLine("ClassLoader 链 (${loaderChain.size}):")
        loaderChain.forEachIndexed { idx, s -> log.appendLine("  [$idx] $s") }

        // 2. Xposed 桥接类可见性测试
        val bridgeClasses = listOf(
            "de.robv.android.xposed.XposedBridge",
            "de.robv.android.xposed.XC_MethodHook",
            "org.lsposed.lspd.core.Main",
            "io.github.libxposed.service.XposedService"
        )
        for (clsName in bridgeClasses) {
            val hit = runCatching { Class.forName(clsName, false, ArtProbe::class.java.classLoader) }.isSuccess
            if (hit) {
                rain++
                log.appendLine("[Xposed类加载成功] $clsName")
            }
        }

        // 3. AOSP 纯 Java 方法 Modifier.isNative 检测（抓部分 ART Hook 修改标志位）
        val pureJavaChecks = listOf(
            "Settings.Secure.getString" to {
                Settings.Secure::class.java.getMethod("getString", ContentResolver::class.java, String::class.java)
            },
            "Build.getRadioVersion" to {
                Build::class.java.getMethod("getRadioVersion")
            },
            "System.getProperty" to {
                java.lang.System::class.java.getMethod("getProperty", String::class.java)
            },
            "MessageDigest.isEqual" to {
                MessageDigest::class.java.getMethod("isEqual", ByteArray::class.java, ByteArray::class.java)
            },
            "File.exists" to {
                File::class.java.getMethod("exists")
            },
            "PackageManager.getInstalledPackages" to {
                context.packageManager.javaClass.getMethod("getInstalledPackages", Int::class.javaPrimitiveType)
            }
        )
        log.appendLine("ART 方法标志检查:")
        for ((name, resolver) in pureJavaChecks) {
            val m = runCatching { resolver() }.getOrNull()
            if (m == null) {
                log.appendLine("  $name: (未解析)")
                continue
            }
            val isNat = Modifier.isNative(m.modifiers)
            log.appendLine("  $name: native=$isNat")
            if (isNat) {
                rain++
                log.appendLine("    -> 异常：纯 Java 方法带有 ACC_NATIVE 标志（疑似 ART Hook）")
            }
        }

        // 4. 调用栈特征扫描
        val st = Thread.currentThread().stackTrace
        for (el in st) {
            val cn = el.className.lowercase()
            if ("xposed" in cn || "lsphooker" in cn || "lsposed" in cn || "pine" in cn) {
                rain++
                log.appendLine("[栈帧命中] ${el.className}.${el.methodName}")
            }
        }

        val weather = when {
            rain > 0 -> Weather.RAIN
            cloud > 0 -> Weather.CLOUD
            else -> Weather.SUN
        }
        val summary = when (weather) {
            Weather.RAIN -> "在 Java / ART 层发现 $rain 处注入或方法篡改迹象！"
            Weather.CLOUD -> "Java / ART 层存在 $cloud 处可疑状态"
            Weather.SUN -> "ClassLoader 链、Xposed 桥及 ART 方法标志均干净"
        }
        return ProbeResult("art_java_integrity", "art", "ART / Java 虚拟机与钩子自检", weather, summary, log.toString())
    }
}
