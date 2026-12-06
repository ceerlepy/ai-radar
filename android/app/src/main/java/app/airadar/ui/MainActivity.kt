package app.airadar.ui

import android.Manifest
import android.content.Intent
import android.os.Build
import android.net.ConnectivityManager
import android.net.Uri
import android.net.VpnService
import android.os.Bundle
import android.provider.Settings
import android.text.format.DateUtils
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.graphics.drawable.toBitmap
import app.airadar.data.ApkScanner
import app.airadar.data.DeepStore
import app.airadar.data.RadarSettings
import app.airadar.data.RadarSettings.Flag
import app.airadar.data.FindingsStore
import app.airadar.detect.ApkSignatures
import app.airadar.data.Sharing
import app.airadar.vpn.RadarVpnService
import kotlinx.coroutines.delay

class MainActivity : ComponentActivity() {

    // Bumped on resume / after actions so Compose re-reads service state and the DB.
    private var tick by mutableIntStateOf(0)
    private val iconCache = HashMap<String, ImageBitmap?>()

    private val vpnConsent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        if (res.resultCode == RESULT_OK) startVpn()
    }

    private val mediaPermission = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { res ->
        val ok = res.values.any { it }
        RadarSettings.setFlag(this, Flag.MEDIA, ok)
        reloadVpn(); tick++
    }

    /** Restart the VPN so a changed mode/flag takes effect. */
    private fun reloadVpn() {
        if (RadarVpnService.isRunning) startService(Intent(this, RadarVpnService::class.java).setAction(RadarVpnService.ACTION_RELOAD))
        window.decorView.postDelayed({ tick++ }, 600)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        setContent { RadarTheme { Home(tick) } }
    }

    override fun onResume() {
        super.onResume(); tick++; Sharing.uploadIfDue(this)
        if (System.currentTimeMillis() - FindingsStore.get(this).lastScanMs() > DateUtils.DAY_IN_MILLIS) scan()
    }

    private fun scan() = ApkScanner.scanAllAsync(this) { runOnUiThread { tick++ } }

    private fun toggle() {
        if (RadarVpnService.isRunning) {
            startService(Intent(this, RadarVpnService::class.java).setAction(RadarVpnService.ACTION_STOP))
        } else {
            val consent = VpnService.prepare(this)
            if (consent != null) vpnConsent.launch(consent) else startVpn()
        }
        window.decorView.postDelayed({ tick++ }, 400)
    }

    private fun startVpn() {
        startService(Intent(this, RadarVpnService::class.java))
        window.decorView.postDelayed({ tick++ }, 400)
    }

    @Composable
    private fun Home(tick: Int) {
        // Live refresh while the screen is open (new findings show up within seconds).
        var live by remember { mutableIntStateOf(0) }
        LaunchedEffect(Unit) { while (true) { delay(5_000); live++ } }
        val t = tick + live

        val running = RadarVpnService.isRunning
        val rows = remember(t) { FindingsStore.get(this).summary(System.currentTimeMillis() - 7 * DateUtils.DAY_IN_MILLIS) }
        val privateDns = remember(t) { privateDnsName() }
        val changes = remember(t) { FindingsStore.get(this).changesAfterUpdate() }
        val scans = remember(t) { FindingsStore.get(this).latestScansWithHits() }
        val scanProgress = ApkScanner.progress
        val since = System.currentTimeMillis() - 7 * DateUtils.DAY_IN_MILLIS
        val deepStore = DeepStore.get(this)
        val tls = remember(t) { deepStore.tlsSummary(since) }
        val hidden = remember(t) { deepStore.hiddenSummary(since) }
        val mediaHits = remember(t) { deepStore.mediaMatches(since) }

        LazyColumn(
            Modifier.fillMaxSize().background(Bg).systemBarsPadding().padding(horizontal = 18.dp),
        ) {
            item { Header() }
            item { Hero(running, rows) }

            if (privateDns != null) {
                item { Spacer(Modifier.height(12.dp)) }
                item { PrivateDnsCard(privateDns) }
            }

            if (changes.isNotEmpty()) {
                item { SectionTitle("Güncellemeden sonra değişenler") }
                item { ChangesCard(changes) }
            }

            item { SectionTitle("Son 7 gün · ağ") }
            if (rows.isEmpty()) {
                item {
                    Card {
                        Text("Henüz bir şey yok", fontWeight = FontWeight.Bold, color = Ink)
                        Spacer(Modifier.height(4.dp))
                        Text(
                            if (running) "İzleme açık. Telefonu normal kullan; AI servislerine bağlanan uygulamalar burada görünecek."
                            else "İzlemeyi başlat ve telefonu normal kullan.",
                            color = Muted, style = MaterialTheme.typography.bodyMedium,
                        )
                    }
                }
            } else {
                item {
                    Card {
                        rows.take(30).forEachIndexed { i, r ->
                            AppRow(r)
                            if (i < minOf(rows.size, 30) - 1) Divider()
                        }
                    }
                }
            }

            item { SectionTitle("Uygulamaların içinde AI") }
            item { ScanCard(scans, scanProgress) }

            item { SectionTitle("Derin analiz") }
            item { DeepCard(t) }

            if (hidden.isNotEmpty()) {
                item { SectionTitle("Gizli AI · olası") }
                item { HiddenCard(hidden) }
            }
            if (mediaHits.isNotEmpty()) {
                item { SectionTitle("Medya → yükleme eşleşmeleri") }
                item { MediaCard(mediaHits) }
            }
            if (tls.isNotEmpty()) {
                item { SectionTitle("Post-quantum şifreleme") }
                item { TlsCard(tls) }
            }

            item { SectionTitle("Herkese açık liste") }
            item { ShareCard() }

            item { SectionTitle("Nasıl çalışır") }
            item {
                Card {
                    HowRow("1", "Telefonda yerel VPN", "Sadece DNS sorguları (hangi adrese gidildiği) AI Radar'dan geçer. Trafik telefondan dışarı gitmez.")
                    HowRow("2", "Şifre çözülmez", "İçerik okunmaz. Sadece hangi uygulamanın hangi AI şirketine bağlandığı kaydedilir.")
                    HowRow("3", "Uygulama dosyaları da taranır", "Uygulamaların içindeki AI kütüphaneleri ve adresleri bulunur; bir güncellemeyle yenisi eklenirse uyarır.")
                    HowRow("4", "Veri sende kalır", "Kayıtlar 30 gün sonra silinir. Paylaşım sadece sen açarsan ve anonim yapılır.")
                }
            }
            item {
                Text(
                    "Bir AI servisine bağlanmak tek başına kötü bir şey değildir; AI Radar şeffaflık içindir. " +
                        "Android aynı anda tek VPN'e izin verir; başka bir VPN açıksa kapanır.",
                    color = Muted, fontSize = 11.sp, lineHeight = 15.sp,
                    modifier = Modifier.padding(start = 4.dp, end = 4.dp, top = 14.dp, bottom = 28.dp),
                )
            }
        }
    }

    @Composable
    private fun Header() {
        Row(Modifier.padding(top = 14.dp, bottom = 16.dp), verticalAlignment = Alignment.CenterVertically) {
            Logo(44.dp)
            Spacer(Modifier.width(12.dp))
            Column {
                Text("AI Radar", style = MaterialTheme.typography.titleLarge, color = Ink)
                Text("Verini AI'ya kim gönderiyor?", color = Muted, fontSize = 13.sp)
            }
        }
    }

    @Composable
    private fun Hero(running: Boolean, rows: List<FindingsStore.Summary>) {
        val apps = rows.map { it.packageName }.distinct().size
        val providers = rows.map { it.provider }.distinct().size
        Column(
            Modifier.fillMaxWidth().clip(RoundedCornerShape(18.dp))
                .background(Brush.linearGradient(listOf(Brand2, BrandDeep))).padding(18.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(10.dp).clip(CircleShape).background(if (running) Color(0xFF7CE3A8) else Color(0x66FFFFFF)))
                Spacer(Modifier.width(8.dp))
                Text(
                    if (!running) "KAPALI" else if (RadarVpnService.isDeep) "İZLENİYOR · DERİN ANALİZ" else "İZLENİYOR",
                    color = Color.White, fontSize = 11.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.8.sp,
                )
            }
            Spacer(Modifier.height(10.dp))
            Text(
                when {
                    apps > 0 -> "Son 7 günde $apps uygulama, $providers AI şirketine bağlandı"
                    running -> "Telefonun izleniyor"
                    else -> "Hangi uygulamaların AI'ya bağlandığını gör"
                },
                color = Color.White, fontSize = 19.sp, fontWeight = FontWeight.Black, lineHeight = 24.sp,
            )
            Spacer(Modifier.height(4.dp))
            Text("OpenAI, Anthropic, Gemini ve 13 AI servisi daha", color = Color(0xCCFFFFFF), fontSize = 13.sp)
            Spacer(Modifier.height(14.dp))
            Button(
                onClick = { toggle() },
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(containerColor = Color.White, contentColor = Brand),
                modifier = Modifier.fillMaxWidth().height(48.dp),
            ) {
                Text(if (running) "Durdur" else "İzlemeyi başlat", fontWeight = FontWeight.Bold, fontSize = 15.sp)
            }
        }
    }

    @Composable
    private fun PrivateDnsCard(name: String) {
        Card(bg = PaleOrange, border = PaleOrange,
            modifier = Modifier.clickable { startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS)) }) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Filled.Warning, null, tint = Orange, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(10.dp))
                Column(Modifier.weight(1f)) {
                    Text("Özel DNS açık", color = Orange, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                    Text(
                        "$name kullanıldığı için AI Radar sorguları göremiyor. Ayarlar › Ağ › Özel DNS'i \"Otomatik\" ya da \"Kapalı\" yap.",
                        color = Ink, fontSize = 12.sp, lineHeight = 16.sp,
                    )
                }
                Icon(Icons.Filled.KeyboardArrowRight, null, tint = Orange, modifier = Modifier.size(20.dp))
            }
        }
    }

    @Composable
    private fun AppRow(r: FindingsStore.Summary) {
        val label = remember(r.packageName) { label(r.packageName) }
        val icon = remember(r.packageName) { icon(r.packageName) }
        Row(Modifier.fillMaxWidth().padding(vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
            if (icon != null) {
                Image(icon, null, Modifier.size(36.dp).clip(RoundedCornerShape(9.dp)))
            } else {
                Box(Modifier.size(36.dp).clip(RoundedCornerShape(9.dp)).background(Neutral), contentAlignment = Alignment.Center) {
                    Text("?", color = Muted, fontWeight = FontWeight.Black)
                }
            }
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(label, color = Ink, fontWeight = FontWeight.Bold, fontSize = 14.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(
                    "${r.count} bağlantı · ${DateUtils.getRelativeTimeSpanString(r.lastSeenMs)}",
                    color = Muted, fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis,
                )
                Text(r.hosts.replace(",", ", "), color = Muted, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                if (r.background > 0 || r.night > 0) {
                    Spacer(Modifier.height(4.dp))
                    Row {
                        if (r.background > 0) Chip("Ekran kapalıyken ${r.background}", Orange, PaleOrange)
                        if (r.background > 0 && r.night > 0) Spacer(Modifier.width(6.dp))
                        if (r.night > 0) Chip("Gece ${r.night}", Orange, PaleOrange)
                    }
                }
            }
            Spacer(Modifier.width(8.dp))
            Chip(r.provider, Brand, PaleBrand)
        }
    }

    @Composable
    private fun ShareCard() {
        var on by remember { mutableStateOf(Sharing.isEnabled(this)) }
        Card {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Anonim istatistik paylaş", color = Ink, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                    Text(
                        "Sadece uygulama adı, AI şirketi ve gün. Adres, IP, içerik ya da kimlik gönderilmez.",
                        color = Muted, fontSize = 12.sp, lineHeight = 16.sp,
                    )
                }
                Spacer(Modifier.width(10.dp))
                Switch(
                    checked = on,
                    onCheckedChange = { on = it; Sharing.setEnabled(this@MainActivity, it) },
                    colors = SwitchDefaults.colors(checkedTrackColor = Brand),
                )
            }
            Spacer(Modifier.height(10.dp))
            Divider()
            Row(
                Modifier.fillMaxWidth()
                    .clickable { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(Sharing.BASE_URL))) }
                    .padding(top = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("\"Verini AI'ya gönderen uygulamalar\" listesini gör", color = Brand, fontWeight = FontWeight.Bold,
                    fontSize = 14.sp, modifier = Modifier.weight(1f))
                Icon(Icons.Filled.KeyboardArrowRight, null, tint = Brand, modifier = Modifier.size(20.dp))
            }
        }
    }

    @Composable
    private fun ChangesCard(changes: List<FindingsStore.Change>) {
        Card(bg = PaleOrange, border = PaleOrange) {
            changes.forEachIndexed { i, c ->
                Row(Modifier.fillMaxWidth().padding(vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                    AppIcon(c.packageName)
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(label(c.packageName), color = Ink, fontWeight = FontWeight.Bold, fontSize = 14.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text(
                            "Son güncellemeden sonra yeni: ${c.newProviders.sorted().joinToString(", ")} (${c.source})",
                            color = Ink, fontSize = 12.sp, lineHeight = 16.sp,
                        )
                    }
                }
                if (i < changes.lastIndex) Divider()
            }
        }
    }

    @OptIn(ExperimentalLayoutApi::class)
    @Composable
    private fun ScanCard(scans: List<FindingsStore.Scan>, p: ApkScanner.Progress) {
        Card {
            Text(
                "Telefondaki uygulamaların dosyaları taranır: içinde AI kütüphanesi ya da AI servis adresi olanlar burada görünür. " +
                    "Bu, uygulamanın AI kullanmaya hazır olduğunu gösterir; ağ listesi ise gerçekten bağlandığını.",
                color = Muted, fontSize = 12.sp, lineHeight = 16.sp,
            )
            Spacer(Modifier.height(10.dp))
            if (p.running) {
                Text("Taranıyor: ${p.done} / ${p.total}", color = Ink, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(6.dp))
                LinearProgressIndicator(
                    progress = { if (p.total == 0) 0f else p.done.toFloat() / p.total },
                    color = Brand, trackColor = PaleBrand, modifier = Modifier.fillMaxWidth(),
                )
            } else {
                OutlinedButton(onClick = { scan(); tick++ }, shape = RoundedCornerShape(12.dp), modifier = Modifier.fillMaxWidth()) {
                    Text(if (scans.isEmpty()) "Uygulamaları tara" else "Yeniden tara", color = Brand, fontWeight = FontWeight.Bold)
                }
            }
            if (scans.isNotEmpty()) {
                Spacer(Modifier.height(8.dp))
                scans.forEachIndexed { i, sc ->
                    Divider()
                    Row(Modifier.fillMaxWidth().padding(vertical = 10.dp), verticalAlignment = Alignment.Top) {
                        AppIcon(sc.packageName)
                        Spacer(Modifier.width(12.dp))
                        Column(Modifier.weight(1f)) {
                            Text(label(sc.packageName), color = Ink, fontWeight = FontWeight.Bold, fontSize = 14.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Spacer(Modifier.height(4.dp))
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                sc.sigs.split(';').filter { it.isNotBlank() }.forEach { e ->
                                    val parts = e.split('|')
                                    val isSdk = parts.getOrNull(1) == ApkSignatures.Kind.SDK.name
                                    Chip(
                                        if (isSdk) "${parts[0]} · kütüphane" else "${parts[0]} · adres",
                                        if (isSdk) Brand else Muted, if (isSdk) PaleBrand else Neutral,
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    @Composable
    private fun DeepCard(refresh: Int) {
        var deep by remember(refresh) { mutableStateOf(RadarSettings.deep(this)) }
        val flags = remember(refresh) { Flag.values().associateWith { mutableStateOf(RadarSettings.flag(this, it)) } }
        Card {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("Derin analiz", color = Ink, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                        Spacer(Modifier.width(8.dp))
                        Chip("Deneysel", Orange, PaleOrange)
                    }
                    Text(
                        "Bütün trafik AI Radar'ın içinden geçer (şifre yine çözülmez). Her bağlantı görülür, aşağıdaki özellikler açılır. " +
                            "İnternet biraz yavaşlayabilir, pil biraz daha çok gidebilir. Sorun olursa kapat.",
                        color = Muted, fontSize = 12.sp, lineHeight = 16.sp,
                    )
                }
                Spacer(Modifier.width(10.dp))
                Switch(
                    checked = deep,
                    onCheckedChange = { deep = it; RadarSettings.setDeep(this@MainActivity, it); reloadVpn() },
                    colors = SwitchDefaults.colors(checkedTrackColor = Brand),
                )
            }
            Spacer(Modifier.height(6.dp))
            Text(
                if (deep) "Açık: aşağıdakileri tek tek açıp kapatabilirsin." else "Bunları kullanmak için önce derin analizi aç.",
                color = if (deep) SignalGreen else Muted, fontSize = 12.sp, fontWeight = FontWeight.Bold,
            )
            Flag.values().forEach { f ->
                val state = flags.getValue(f)
                Divider()
                Row(
                    Modifier.fillMaxWidth().alpha(if (deep) 1f else 0.4f).padding(vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(f.title, color = Ink, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                        Text(f.subtitle, color = Muted, fontSize = 12.sp, lineHeight = 16.sp)
                    }
                    Spacer(Modifier.width(10.dp))
                    Switch(
                        checked = state.value,
                        enabled = deep,
                        onCheckedChange = { on ->
                            if (f == Flag.MEDIA && on) {
                                state.value = true
                                mediaPermission.launch(
                                    if (Build.VERSION.SDK_INT >= 33) arrayOf(Manifest.permission.READ_MEDIA_IMAGES, Manifest.permission.READ_MEDIA_AUDIO)
                                    else arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE),
                                )
                            } else {
                                state.value = on; RadarSettings.setFlag(this@MainActivity, f, on); reloadVpn()
                            }
                        },
                        colors = SwitchDefaults.colors(checkedTrackColor = Brand),
                    )
                }
            }
        }
    }

    @Composable
    private fun TlsCard(rows: List<DeepStore.Tls>) {
        Card {
            Text(
                "Kuantum sonrası (ML-KEM) şifreleme, bugün kaydedilen trafiğin ileride kuantum bilgisayarla çözülmesine karşı korur.",
                color = Muted, fontSize = 12.sp, lineHeight = 16.sp,
            )
            rows.take(40).forEach { r ->
                Divider()
                Row(Modifier.fillMaxWidth().padding(vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                    AppIcon(r.packageName)
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(label(r.packageName), color = Ink, fontWeight = FontWeight.Bold, fontSize = 14.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text("${r.connections} bağlantı · ${r.pqUsed} tanesi PQ", color = Muted, fontSize = 12.sp)
                        if (r.ja4.isNotEmpty()) Text("JA4 ${r.ja4}", color = Muted, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    Spacer(Modifier.width(8.dp))
                    when {
                        r.pqUsed > 0 && r.pqUsed == r.connections -> Chip("PQ var", SignalGreen, PaleSignalGreen)
                        r.pqUsed > 0 -> Chip("Kısmen PQ", Orange, PaleOrange)
                        r.pqOffered > 0 -> Chip("Sunucu desteklemiyor", Orange, PaleOrange)
                        else -> Chip("PQ yok", Red, PaleRed)
                    }
                }
            }
        }
    }

    @Composable
    private fun HiddenCard(rows: List<DeepStore.Hidden>) {
        Card {
            Text(
                "Bu uygulamalar bilinen bir AI şirketine değil, başka bir sunucuya bağlanırken AI cevaplarına benzeyen bir akış gördük. " +
                    "Bu bir tahmindir: uygulama AI'yı kendi sunucusunun arkasında kullanıyor olabilir.",
                color = Muted, fontSize = 12.sp, lineHeight = 16.sp,
            )
            rows.take(30).forEach { r ->
                Divider()
                Row(Modifier.fillMaxWidth().padding(vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                    AppIcon(r.packageName)
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(label(r.packageName), color = Ink, fontWeight = FontWeight.Bold, fontSize = 14.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text("${r.host} · ${r.count} kez · ${DateUtils.getRelativeTimeSpanString(r.lastMs)}", color = Muted, fontSize = 12.sp,
                            maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    Spacer(Modifier.width(8.dp))
                    Chip("Olası AI", Brand, PaleBrand)
                }
            }
        }
    }

    @Composable
    private fun MediaCard(rows: List<DeepStore.MediaMatch>) {
        Card(bg = PaleOrange, border = PaleOrange) {
            rows.take(20).forEachIndexed { i, r ->
                if (i > 0) Divider()
                Row(Modifier.fillMaxWidth().padding(vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                    AppIcon(r.packageName)
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(label(r.packageName), color = Ink, fontWeight = FontWeight.Bold, fontSize = 14.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        val ai = app.airadar.detect.AiEndpoints.match(r.host)?.name
                        Text(
                            "Yeni ${r.kind}, ${r.delayMs / 1000} sn sonra ${r.bytes / 1024} KB olarak ${ai ?: r.host} adresine yüklenmiş olabilir · " +
                                DateUtils.getRelativeTimeSpanString(r.ts),
                            color = Ink, fontSize = 12.sp, lineHeight = 16.sp,
                        )
                    }
                }
            }
        }
    }

    @Composable
    private fun AppIcon(pkg: String) {
        val icon = remember(pkg) { icon(pkg) }
        if (icon != null) Image(icon, null, Modifier.size(36.dp).clip(RoundedCornerShape(9.dp)))
        else Box(Modifier.size(36.dp).clip(RoundedCornerShape(9.dp)).background(Neutral), contentAlignment = Alignment.Center) {
            Text("?", color = Muted, fontWeight = FontWeight.Black)
        }
    }

    @Composable
    private fun HowRow(n: String, title: String, text: String) {
        Row(Modifier.padding(vertical = 6.dp)) {
            Box(Modifier.size(22.dp).clip(CircleShape).background(PaleBrand), contentAlignment = Alignment.Center) {
                Text(n, color = Brand, fontWeight = FontWeight.Black, fontSize = 11.sp)
            }
            Spacer(Modifier.width(10.dp))
            Column {
                Text(title, color = Ink, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                Text(text, color = Muted, fontSize = 12.sp, lineHeight = 16.sp)
            }
        }
    }

    private fun label(pkg: String): String = when {
        pkg.startsWith("uid:") -> "Belirlenemeyen uygulama"
        else -> try {
            packageManager.getApplicationLabel(packageManager.getApplicationInfo(pkg, 0)).toString()
        } catch (e: Exception) { pkg }
    }

    private fun icon(pkg: String): ImageBitmap? = iconCache.getOrPut(pkg) {
        if (pkg.startsWith("uid:")) null
        else try { packageManager.getApplicationIcon(pkg).toBitmap(96, 96).asImageBitmap() } catch (e: Exception) { null }
    }

    /** Strict Private DNS (a hostname set in settings) bypasses our resolver. */
    private fun privateDnsName(): String? {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return null
        // When our VPN is up, activeNetwork is the VPN itself, so look at every network.
        @Suppress("DEPRECATION")
        return cm.allNetworks.firstNotNullOfOrNull { cm.getLinkProperties(it)?.privateDnsServerName }
    }
}
