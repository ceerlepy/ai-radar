package app.airadar.data

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper

/**
 * Plain SQLite (no Room).
 *  - findings: one row per observed AI lookup (with screen state and app version)
 *  - apk_scan: static scan result per app version
 */
class FindingsStore private constructor(ctx: Context) : SQLiteOpenHelper(ctx, "findings.db", null, 2) {

    data class Summary(
        val packageName: String, val provider: String, val hosts: String,
        val count: Int, val lastSeenMs: Long, val background: Int, val night: Int,
    )
    data class Daily(val day: String, val packageName: String, val provider: String, val hits: Int)
    data class Scan(val packageName: String, val versionCode: Long, val sigs: String, val scannedMs: Long)
    data class Change(val packageName: String, val versionCode: Long, val newProviders: Set<String>, val source: String)

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL("CREATE TABLE findings (pkg TEXT NOT NULL, provider TEXT NOT NULL, host TEXT NOT NULL, ts INTEGER NOT NULL, bg INTEGER NOT NULL DEFAULT 0, ver INTEGER NOT NULL DEFAULT 0)")
        db.execSQL("CREATE INDEX idx_findings_ts ON findings(ts)")
        createScan(db)
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        if (oldVersion < 2) {
            db.execSQL("ALTER TABLE findings ADD COLUMN bg INTEGER NOT NULL DEFAULT 0")
            db.execSQL("ALTER TABLE findings ADD COLUMN ver INTEGER NOT NULL DEFAULT 0")
            createScan(db)
        }
    }

    private fun createScan(db: SQLiteDatabase) {
        db.execSQL("CREATE TABLE IF NOT EXISTS apk_scan (pkg TEXT NOT NULL, ver INTEGER NOT NULL, sigs TEXT NOT NULL, ts INTEGER NOT NULL, PRIMARY KEY (pkg, ver))")
    }

    // ---- findings ----

    fun add(pkg: String, provider: String, host: String, ts: Long, background: Boolean, versionCode: Long) {
        writableDatabase.insert("findings", null, ContentValues().apply {
            put("pkg", pkg); put("provider", provider); put("host", host); put("ts", ts)
            put("bg", if (background) 1 else 0); put("ver", versionCode)
        })
    }

    fun summary(sinceMs: Long): List<Summary> {
        val out = ArrayList<Summary>()
        // "night" = 00:00–05:59 local time
        readableDatabase.rawQuery(
            """SELECT pkg, provider, GROUP_CONCAT(DISTINCT host), COUNT(*), MAX(ts), SUM(bg),
                      SUM(CAST(strftime('%H', ts / 1000, 'unixepoch', 'localtime') AS INTEGER) < 6)
               FROM findings WHERE ts >= ? GROUP BY pkg, provider ORDER BY COUNT(*) DESC""",
            arrayOf(sinceMs.toString()),
        ).use { c ->
            while (c.moveToNext()) out += Summary(c.getString(0), c.getString(1), c.getString(2) ?: "", c.getInt(3), c.getLong(4), c.getInt(5), c.getInt(6))
        }
        return out
    }

    /** Per-day aggregates for anonymous sharing. Unknown apps ("uid:…") are never shared. */
    fun daily(sinceMs: Long): List<Daily> {
        val out = ArrayList<Daily>()
        readableDatabase.rawQuery(
            """SELECT strftime('%Y-%m-%d', ts / 1000, 'unixepoch') AS day, pkg, provider, COUNT(*)
               FROM findings WHERE ts >= ? AND pkg NOT LIKE 'uid:%'
               GROUP BY day, pkg, provider""",
            arrayOf(sinceMs.toString()),
        ).use { c ->
            while (c.moveToNext()) out += Daily(c.getString(0), c.getString(1), c.getString(2), c.getInt(3))
        }
        return out
    }

    fun prune(beforeMs: Long) {
        writableDatabase.delete("findings", "ts < ?", arrayOf(beforeMs.toString()))
    }

    // ---- static scan ----

    fun scanFor(pkg: String, versionCode: Long): Scan? =
        readableDatabase.rawQuery("SELECT sigs, ts FROM apk_scan WHERE pkg = ? AND ver = ?", arrayOf(pkg, versionCode.toString())).use { c ->
            if (c.moveToFirst()) Scan(pkg, versionCode, c.getString(0), c.getLong(1)) else null
        }

    fun putScan(pkg: String, versionCode: Long, sigs: String, ts: Long) {
        writableDatabase.insertWithOnConflict("apk_scan", null, ContentValues().apply {
            put("pkg", pkg); put("ver", versionCode); put("sigs", sigs); put("ts", ts)
        }, SQLiteDatabase.CONFLICT_REPLACE)
    }

    /** Latest scan per app that found something. */
    fun latestScansWithHits(): List<Scan> {
        val out = ArrayList<Scan>()
        readableDatabase.rawQuery(
            """SELECT s.pkg, s.ver, s.sigs, s.ts FROM apk_scan s
               JOIN (SELECT pkg, MAX(ver) AS ver FROM apk_scan GROUP BY pkg) m ON m.pkg = s.pkg AND m.ver = s.ver
               WHERE s.sigs != '' ORDER BY s.pkg""",
            null,
        ).use { c -> while (c.moveToNext()) out += Scan(c.getString(0), c.getLong(1), c.getString(2), c.getLong(3)) }
        return out
    }

    fun lastScanMs(): Long = readableDatabase.rawQuery("SELECT MAX(ts) FROM apk_scan", null).use { c ->
        if (c.moveToFirst()) c.getLong(0) else 0L
    }

    // ---- behaviour changed after update ----

    /**
     * Apps whose newest version reaches AI providers that no older version did,
     * judged from network findings and from static scans. Only apps we have seen
     * in at least two versions qualify (no alert on first install).
     */
    fun changesAfterUpdate(): List<Change> {
        val out = ArrayList<Change>()

        val net = HashMap<String, HashMap<Long, MutableSet<String>>>()
        readableDatabase.rawQuery("SELECT DISTINCT pkg, ver, provider FROM findings WHERE ver > 0", null).use { c ->
            while (c.moveToNext()) net.getOrPut(c.getString(0)) { HashMap() }.getOrPut(c.getLong(1)) { HashSet() } += c.getString(2)
        }
        val scans = HashMap<String, HashMap<Long, Set<String>>>()
        readableDatabase.rawQuery("SELECT pkg, ver, sigs FROM apk_scan", null).use { c ->
            while (c.moveToNext()) scans.getOrPut(c.getString(0)) { HashMap() }[c.getLong(1)] =
                app.airadar.detect.ApkSignatures.providersOf(c.getString(2))
        }

        fun diff(map: Map<String, Map<Long, Set<String>>>, source: String) {
            for ((pkg, byVer) in map) {
                if (byVer.size < 2) continue
                val newest = byVer.keys.max()
                val before = byVer.filterKeys { it < newest }.values.flatten().toSet()
                val added = byVer.getValue(newest) - before
                if (added.isNotEmpty()) out += Change(pkg, newest, added, source)
            }
        }
        diff(net, "ağ")
        diff(scans, "uygulama dosyası")
        return out
    }

    companion object {
        @Volatile private var instance: FindingsStore? = null
        fun get(ctx: Context): FindingsStore =
            instance ?: synchronized(this) { instance ?: FindingsStore(ctx.applicationContext).also { instance = it } }
    }
}
