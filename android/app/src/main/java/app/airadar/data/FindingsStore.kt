package app.airadar.data

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper

/**
 * Plain SQLite (no Room) so the project builds with zero extra dependencies.
 * One row per observed AI lookup; the UI aggregates.
 */
class FindingsStore private constructor(ctx: Context) : SQLiteOpenHelper(ctx, "findings.db", null, 1) {

    data class Summary(val packageName: String, val provider: String, val hosts: String, val count: Int, val lastSeenMs: Long)

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL("CREATE TABLE findings (pkg TEXT NOT NULL, provider TEXT NOT NULL, host TEXT NOT NULL, ts INTEGER NOT NULL)")
        db.execSQL("CREATE INDEX idx_findings_ts ON findings(ts)")
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) = Unit

    fun add(pkg: String, provider: String, host: String, ts: Long) {
        writableDatabase.insert("findings", null, ContentValues().apply {
            put("pkg", pkg); put("provider", provider); put("host", host); put("ts", ts)
        })
    }

    fun summary(sinceMs: Long): List<Summary> {
        val out = ArrayList<Summary>()
        readableDatabase.rawQuery(
            """SELECT pkg, provider, GROUP_CONCAT(DISTINCT host), COUNT(*), MAX(ts)
               FROM findings WHERE ts >= ? GROUP BY pkg, provider ORDER BY COUNT(*) DESC""",
            arrayOf(sinceMs.toString()),
        ).use { c ->
            while (c.moveToNext()) out += Summary(c.getString(0), c.getString(1), c.getString(2) ?: "", c.getInt(3), c.getLong(4))
        }
        return out
    }

    data class Daily(val day: String, val packageName: String, val provider: String, val hits: Int)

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

    companion object {
        @Volatile private var instance: FindingsStore? = null
        fun get(ctx: Context): FindingsStore =
            instance ?: synchronized(this) { instance ?: FindingsStore(ctx.applicationContext).also { instance = it } }
    }
}
