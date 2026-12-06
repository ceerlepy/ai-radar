package app.airadar.data

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.util.Log
import app.airadar.detect.ApkSignatures
import java.io.File
import java.util.zip.ZipFile
import kotlin.concurrent.thread

/**
 * Scans installed apps' APKs (base + splits) for embedded AI SDKs and AI API
 * endpoints. Results are cached per (package, versionCode), so a rescan only
 * reads apps that were installed or updated since the last run.
 */
object ApkScanner {

    data class Progress(val done: Int, val total: Int, val running: Boolean)

    @Volatile var progress = Progress(0, 0, false)
        private set

    private const val MAX_ENTRY_BYTES = 64L * 1024 * 1024

    fun scanAllAsync(ctx: Context, onDone: () -> Unit = {}) {
        if (progress.running) return
        val app = ctx.applicationContext
        thread(name = "radar-apkscan", priority = Thread.MIN_PRIORITY) {
            try { scanAll(app) } catch (e: Exception) { Log.w("AiRadar", "apk scan failed", e) }
            finally { progress = progress.copy(running = false); onDone() }
        }
    }

    private fun scanAll(ctx: Context) {
        val pm = ctx.packageManager
        val store = FindingsStore.get(ctx)
        val pkgs = pm.getInstalledPackages(0).filter { pi ->
            val ai = pi.applicationInfo ?: return@filter false
            // User apps and updated system apps; skip our own app.
            pi.packageName != ctx.packageName &&
                (ai.flags and ApplicationInfo.FLAG_SYSTEM == 0 || ai.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP != 0)
        }
        progress = Progress(0, pkgs.size, true)
        pkgs.forEachIndexed { i, pi ->
            val ver = pi.longVersionCode
            if (store.scanFor(pi.packageName, ver) == null) {
                val sigs = scanPackage(pi.applicationInfo!!)
                store.putScan(pi.packageName, ver, ApkSignatures.encode(sigs), System.currentTimeMillis())
            }
            progress = Progress(i + 1, pkgs.size, true)
        }
    }

    fun scanPackage(ai: ApplicationInfo): Set<ApkSignatures.Sig> {
        val found = HashSet<ApkSignatures.Sig>()
        val apks = listOfNotNull(ai.sourceDir) + (ai.splitSourceDirs?.toList() ?: emptyList())
        for (path in apks) {
            val f = File(path)
            if (!f.canRead()) continue
            try {
                ZipFile(f).use { zip ->
                    for (e in zip.entries()) {
                        val n = e.name
                        if (!(n.endsWith(".dex") && !n.contains('/'))) continue
                        if (e.size > MAX_ENTRY_BYTES) continue
                        val bytes = zip.getInputStream(e).use { it.readBytes() }
                        found += ApkSignatures.scan(bytes)
                    }
                }
            } catch (e: Exception) {
                Log.w("AiRadar", "cannot scan $path", e)
            }
        }
        return found
    }

    fun versionCode(pm: PackageManager, pkg: String): Long =
        try { pm.getPackageInfo(pkg, 0).longVersionCode } catch (e: Exception) { 0L }
}
