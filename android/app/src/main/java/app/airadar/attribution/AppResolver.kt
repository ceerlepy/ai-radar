package app.airadar.attribution

import android.content.Context
import android.net.ConnectivityManager
import android.system.OsConstants
import java.net.InetAddress
import java.net.InetSocketAddress

/** Maps a flow to the app that owns it (API 29+). */
class AppResolver(context: Context) {
    private val cm = context.getSystemService(ConnectivityManager::class.java)
    private val pm = context.packageManager
    private val cache = HashMap<Int, String>()

    fun uidFor(tcp: Boolean, localIp: String, localPort: Int, remoteIp: String, remotePort: Int): Int = try {
        cm.getConnectionOwnerUid(
            if (tcp) OsConstants.IPPROTO_TCP else OsConstants.IPPROTO_UDP,
            InetSocketAddress(InetAddress.getByName(localIp), localPort),
            InetSocketAddress(InetAddress.getByName(remoteIp), remotePort),
        )
    } catch (e: SecurityException) { -1 } catch (e: IllegalArgumentException) { -1 }

    fun packageFor(uid: Int): String = cache.getOrPut(uid) {
        pm.getPackagesForUid(uid)?.firstOrNull() ?: "uid:$uid"
    }
}
