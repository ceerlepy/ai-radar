package app.airadar.data

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper

/** Results of deep mode: TLS (post-quantum, JA4), hidden AI streams, media→upload matches. */
class DeepStore private constructor(ctx: Context) : SQLiteOpenHelper(ctx, "deep.db", null, 1) {

    data class Tls(val packageName: String, val connections: Int, val pqOffered: Int, val pqUsed: Int, val ja4: String, val hosts: String)
    data class Hidden(val packageName: String, val host: String, val count: Int, val lastMs: Long)
    data class MediaMatch(val packageName: String, val host: String, val kind: String, val bytes: Long, val delayMs: Long, val ts: Long)

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL("CREATE TABLE tls (pkg TEXT NOT NULL, host TEXT NOT NULL, offered INTEGER NOT NULL, used INTEGER NOT NULL, ja4 TEXT NOT NULL, ts INTEGER NOT NULL)")
        db.execSQL("CREATE TABLE hidden (pkg TEXT NOT NULL, host TEXT NOT NULL, score REAL NOT NULL, ts INTEGER NOT NULL)")
        db.execSQL("CREATE TABLE media (pkg TEXT NOT NULL, host TEXT NOT NULL, kind TEXT NOT NULL, bytes INTEGER NOT NULL, delay INTEGER NOT NULL, ts INTEGER NOT NULL)")
        for (t in listOf("tls", "hidden", "media")) db.execSQL("CREATE INDEX idx_${t}_ts ON $t(ts)")
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) = Unit

    /** used: 1 = PQ negotiated, 0 = not, -1 = unknown */
    fun addTls(pkg: String, host: String, offered: Boolean, used: Int, ja4: String, ts: Long) {
        writableDatabase.insert("tls", null, ContentValues().apply {
            put("pkg", pkg); put("host", host); put("offered", if (offered) 1 else 0); put("used", used); put("ja4", ja4); put("ts", ts)
        })
    }

    fun addHidden(pkg: String, host: String, score: Double, ts: Long) {
        writableDatabase.insert("hidden", null, ContentValues().apply { put("pkg", pkg); put("host", host); put("score", score); put("ts", ts) })
    }

    fun addMedia(pkg: String, host: String, kind: String, bytes: Long, delayMs: Long, ts: Long) {
        writableDatabase.insert("media", null, ContentValues().apply {
            put("pkg", pkg); put("host", host); put("kind", kind); put("bytes", bytes); put("delay", delayMs); put("ts", ts)
        })
    }

    fun tlsSummary(sinceMs: Long): List<Tls> = query(
        """SELECT pkg, COUNT(*), SUM(offered), SUM(used = 1),
                  (SELECT ja4 FROM tls t2 WHERE t2.pkg = tls.pkg AND ja4 != '' GROUP BY ja4 ORDER BY COUNT(*) DESC LIMIT 1),
                  GROUP_CONCAT(DISTINCT host)
           FROM tls WHERE ts >= ? GROUP BY pkg ORDER BY SUM(used = 1) * 1.0 / COUNT(*) ASC, COUNT(*) DESC""", sinceMs,
    ) { Tls(it.getString(0), it.getInt(1), it.getInt(2), it.getInt(3), it.getString(4) ?: "", it.getString(5) ?: "") }

    fun hiddenSummary(sinceMs: Long): List<Hidden> = query(
        "SELECT pkg, host, COUNT(*), MAX(ts) FROM hidden WHERE ts >= ? GROUP BY pkg, host ORDER BY COUNT(*) DESC", sinceMs,
    ) { Hidden(it.getString(0), it.getString(1), it.getInt(2), it.getLong(3)) }

    fun mediaMatches(sinceMs: Long): List<MediaMatch> = query(
        "SELECT pkg, host, kind, bytes, delay, ts FROM media WHERE ts >= ? ORDER BY ts DESC LIMIT 50", sinceMs,
    ) { MediaMatch(it.getString(0), it.getString(1), it.getString(2), it.getLong(3), it.getLong(4), it.getLong(5)) }

    fun prune(beforeMs: Long) {
        for (t in listOf("tls", "hidden", "media")) writableDatabase.delete(t, "ts < ?", arrayOf(beforeMs.toString()))
    }

    private fun <T> query(sql: String, since: Long, map: (android.database.Cursor) -> T): List<T> {
        val out = ArrayList<T>()
        readableDatabase.rawQuery(sql, arrayOf(since.toString())).use { c -> while (c.moveToNext()) out += map(c) }
        return out
    }

    companion object {
        @Volatile private var instance: DeepStore? = null
        fun get(ctx: Context): DeepStore =
            instance ?: synchronized(this) { instance ?: DeepStore(ctx.applicationContext).also { instance = it } }
    }
}
