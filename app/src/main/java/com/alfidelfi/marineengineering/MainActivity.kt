package com.alfidelfi.mumbai

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.*
import android.graphics.pdf.PdfRenderer
import android.net.Uri
import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.provider.Settings
import android.view.WindowManager
import android.webkit.*
import androidx.activity.OnBackPressedCallback
import androidx.appcompat.app.AppCompatActivity
import org.json.JSONObject
import java.io.*
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.text.SimpleDateFormat
import java.util.*
import java.util.zip.InflaterInputStream
import java.util.zip.ZipInputStream
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class MainActivity : AppCompatActivity() {

    private lateinit var webView: WebView
    private val freePreviewStems = setOf("index", "brij_shrivastava")
    private val rawEd25519PublicHex = "CF56722D20A3BABEF1231C77535A9CCE827D61261EC731BC006FBBB73965574D"

    private val previewEntries = HashMap<String, ByteArray>()
    private var paidEntries: HashMap<String, ByteArray>? = null
    private val pdfLock = Any()

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // BLOCK SCREENSHOTS & SCREEN RECORDING SYSTEM-WIDE
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )

        setContentView(R.layout.activity_main)
        loadPreviewVault()
        restoreSavedLicenseIfValid()

        webView = findViewById(R.id.courseWebView)
        webView.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            allowFileAccess = false
            allowContentAccess = false
            builtInZoomControls = true
            displayZoomControls = false
            setSupportZoom(true)
        }

        webView.setOnLongClickListener { true }
        webView.isLongClickable = false
        webView.addJavascriptInterface(CourseBridge(), "AlfiAndroid")

        webView.webViewClient = object : WebViewClient() {
            override fun shouldInterceptRequest(
                view: WebView,
                request: WebResourceRequest
            ): WebResourceResponse? {
                val url = request.url ?: return null
                if (url.host == "appassets.alfidelfi.local") {
                    return handleVirtualRequest(url)
                }
                return super.shouldInterceptRequest(view, request)
            }

            override fun shouldOverrideUrlLoading(
                view: WebView,
                request: WebResourceRequest
            ): Boolean {
                val url = request.url.toString()
                return !url.startsWith("https://appassets.alfidelfi.local/")
            }
        }

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (webView.canGoBack()) {
                    webView.goBack()
                } else {
                    finish()
                }
            }
        })

        webView.loadUrl("https://appassets.alfidelfi.local/course/index.html")
    }

    @SuppressLint("HardwareIds")
    private fun getDeviceCode(): String {
        val androidId = Settings.Secure.getString(contentResolver, Settings.Secure.ANDROID_ID) ?: "UNKNOWN_ANDROID"
        val digest = sha256("ALFI-HW-$androidId".toByteArray(Charsets.UTF_8))
        val hex = digest.joinToString("") { "%02X".format(it) }.substring(0, 8)
        return "ALFI-${hex.substring(0, 4)}-${hex.substring(4, 8)}"
    }

    private fun normalizeStudentName(name: String): String {
        return name.uppercase(Locale.US)
            .replace(Regex("[^A-Z0-9 ]+"), " ")
            .trim()
            .replace(Regex("\\s+"), " ")
            .take(32)
    }

    private fun buildEd25519PublicKey(): PublicKey {
        val spkiPrefix = hexToBytes("302A300506032B6570032100")
        val rawKey = hexToBytes(rawEd25519PublicHex)
        val spec = X509EncodedKeySpec(spkiPrefix + rawKey)
        return KeyFactory.getInstance("Ed25519").generatePublic(spec)
    }

    private fun verifyAndUnlock(studentName: String, mobileNumber: String, licenseKey: String): Pair<Boolean, String> {
        val cleanDev = getDeviceCode()
        val cleanName = normalizeStudentName(studentName)
        val cleanMob = mobileNumber.filter { it.isDigit() }.takeLast(10)
        val cleanKey = licenseKey.trim().uppercase(Locale.US)

        if (cleanName.length < 2) return Pair(false, "Please enter your Full Name exactly as sent on WhatsApp.")
        if (cleanMob.length < 10) return Pair(false, "Please enter a valid 10-digit Mobile Number.")

        val parts = cleanKey.split("-", limit = 4)
        if (parts.size != 4 || parts[0] != "ALFI") {
            return Pair(false, "Invalid License Key format.")
        }

        val expStr = parts[1]
        val vaultSecret = parts[2]
        val sigB32 = parts[3]

        if (expStr != "LIFETIME") {
            if (!expStr.matches(Regex("\\d{8}"))) return Pair(false, "Invalid expiry date in key.")
            val today = SimpleDateFormat("yyyyMMdd", Locale.US).format(Date())
            if (today > expStr) {
                return Pair(false, "License expired on ${expStr.substring(0,4)}-${expStr.substring(4,6)}-${expStr.substring(6,8)}.")
            }
        }

        return try {
            val sigBytes = decodeBase32(sigB32)
            val payload = "$cleanDev|$cleanName|$cleanMob|$expStr|$vaultSecret".toByteArray(Charsets.UTF_8)
            val verifier = Signature.getInstance("Ed25519")
            verifier.initVerify(buildEd25519PublicKey())
            verifier.update(payload)
            if (!verifier.verify(sigBytes)) {
                return Pair(false, "License Key does not match this Device Code, Name, or Mobile Number.")
            }
            decryptPaidVault(vaultSecret)
            Pair(true, "Licensed to $cleanName ($expStr)")
        } catch (e: Exception) {
            Pair(false, "Activation failed: ${e.message}")
        }
    }

    private fun restoreSavedLicenseIfValid() {
        val prefs = getSharedPreferences("alfi_license", Context.MODE_PRIVATE)
        val savedName = prefs.getString("name", "") ?: ""
        val savedMob = prefs.getString("mobile", "") ?: ""
        val savedKey = prefs.getString("key", "") ?: ""
        if (savedName.isNotEmpty() && savedMob.isNotEmpty() && savedKey.isNotEmpty()) {
            verifyAndUnlock(savedName, savedMob, savedKey)
        }
    }

    private fun getLicenseState(): LicenseState {
        val dev = getDeviceCode()
        val prefs = getSharedPreferences("alfi_license", Context.MODE_PRIVATE)
        val savedName = prefs.getString("name", "") ?: ""
        val savedMob = prefs.getString("mobile", "") ?: ""
        val savedKey = prefs.getString("key", "") ?: ""
        if (savedName.isNotEmpty() && savedMob.isNotEmpty() && savedKey.isNotEmpty() && paidEntries != null) {
            val cleanName = normalizeStudentName(savedName)
            val cleanMob = savedMob.filter { it.isDigit() }.takeLast(10)
            return LicenseState(true, dev, cleanName, cleanMob, "Licensed to $cleanName")
        }
        return LicenseState(false, dev, "FREE SAMPLE", "FREE-TRIAL", "Free Sample Mode (First Surveyor Unlocked)")
    }

    data class LicenseState(
        val licensed: Boolean,
        val deviceCode: String,
        val studentName: String,
        val mobile: String,
        val statusText: String
    )

    private fun loadPreviewVault() {
        if (previewEntries.isNotEmpty()) return
        try {
            assets.open("preview_vault.dat").use { rawIn ->
                InflaterInputStream(rawIn).use { infIn ->
                    ZipInputStream(infIn).use { zis ->
                        var entry = zis.nextEntry
                        while (entry != null) {
                            if (!entry.isDirectory) {
                                previewEntries[entry.name.lowercase(Locale.US)] = zis.readBytes()
                            }
                            entry = zis.nextEntry
                        }
                    }
                }
            }
        } catch (_: Exception) {}
    }

    private fun decryptPaidVault(vaultSecret: String) {
        if (paidEntries != null) return
        val raw = assets.open("paid_vault.dat").use { it.readBytes() }
        val nonce = raw.copyOfRange(0, 12)
        val ciphertext = raw.copyOfRange(12, raw.size)
        val aesKey = sha256("ALFI-AES256-KEY-$vaultSecret".toByteArray(Charsets.UTF_8))

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(128, nonce))
        val zipBytes = cipher.doFinal(ciphertext)

        val map = HashMap<String, ByteArray>()
        ZipInputStream(ByteArrayInputStream(zipBytes)).use { zis ->
            var entry = zis.nextEntry
            while (entry != null) {
                if (!entry.isDirectory) {
                    map[entry.name.lowercase(Locale.US)] = zis.readBytes()
                }
                entry = zis.nextEntry
            }
        }
        paidEntries = map
    }

    private fun findVaultFile(cleanRel: String, licensed: Boolean): ByteArray? {
        val low = cleanRel.trimStart('/').lowercase(Locale.US)
        val base = File(low).name

        previewEntries[low]?.let { return it }
        previewEntries.entries.firstOrNull { it.key.endsWith("/$low") || File(it.key).name == base }?.let { return it.value }

        if (licensed && paidEntries != null) {
            val pMap = paidEntries!!
            pMap[low]?.let { return it }
            pMap.entries.firstOrNull { it.key.endsWith("/$low") || File(it.key).name == base }?.let { return it.value }
        }
        return null
    }

    private fun handleVirtualRequest(uri: Uri): WebResourceResponse {
        val path = uri.path ?: "/course/index.html"
        val state = getLicenseState()

        if (path == "/activate") {
            val html = buildActivateHtml(state, "")
            return WebResourceResponse("text/html", "UTF-8", ByteArrayInputStream(html.toByteArray(Charsets.UTF_8)))
        }

        if (path.startsWith("/render-page/")) {
            val rest = path.removePrefix("/render-page/")
            val slashIdx = rest.indexOf('/')
            if (slashIdx <= 0) return empty404()
            val pageNum = rest.substring(0, slashIdx).toIntOrNull() ?: return empty404()
            val pdfRel = rest.substring(slashIdx + 1)
            val stem = File(pdfRel).nameWithoutExtension.lowercase(Locale.US)
            if (!state.licensed && stem !in freePreviewStems) return empty404()

            val pdfBytes = findVaultFile(pdfRel, state.licensed) ?: return empty404()
            val pngBytes = renderWatermarkedPdfPage(pdfBytes, pageNum, state)
            return WebResourceResponse("image/png", null, ByteArrayInputStream(pngBytes))
        }

        val relPath = path.removePrefix("/course/").ifEmpty { "index.html" }
        val fileObj = File(relPath)
        val stemLow = fileObj.nameWithoutExtension.lowercase(Locale.US)
        val extLow = fileObj.extension.lowercase(Locale.US)

        if (!state.licensed && stemLow !in freePreviewStems) {
            val html = buildActivateHtml(
                state,
                "'${fileObj.nameWithoutExtension.replace('_', ' ')}' is part of the full paid course. Free sample includes Brij / Shrivastava."
            )
            return WebResourceResponse("text/html", "UTF-8", ByteArrayInputStream(html.toByteArray(Charsets.UTF_8)))
        }

        val rawBytes = findVaultFile(relPath, state.licensed) ?: return empty404()

        if (extLow == "pdf") {
            val pageCount = getPdfPageCount(rawBytes)
            val viewerHtml = buildPdfViewerHtml(fileObj.name, relPath, pageCount, state)
            return WebResourceResponse("text/html", "UTF-8", ByteArrayInputStream(viewerHtml.toByteArray(Charsets.UTF_8)))
        }

        if (extLow == "html" || extLow == "htm") {
            var htmlText = String(rawBytes, Charsets.UTF_8)
            val shield = buildTopBannerHtml(state)
            htmlText = htmlText.replace(Regex("(<body[^>]*>)", RegexOption.IGNORE_CASE), "$1$shield")
            return WebResourceResponse("text/html", "UTF-8", ByteArrayInputStream(htmlText.toByteArray(Charsets.UTF_8)))
        }

        return empty404()
    }

    private fun getPdfPageCount(pdfBytes: ByteArray): Int = synchronized(pdfLock) {
        val tmp = File(cacheDir, "tmp_count.pdf")
        tmp.writeBytes(pdfBytes)
        val pfd = ParcelFileDescriptor.open(tmp, ParcelFileDescriptor.MODE_READ_ONLY)
        val renderer = PdfRenderer(pfd)
        val count = renderer.pageCount
        renderer.close()
        pfd.close()
        tmp.delete()
        count
    }

    private fun renderWatermarkedPdfPage(pdfBytes: ByteArray, pageNum: Int, state: LicenseState): ByteArray = synchronized(pdfLock) {
        val tmp = File(cacheDir, "tmp_render.pdf")
        tmp.writeBytes(pdfBytes)
        val pfd = ParcelFileDescriptor.open(tmp, ParcelFileDescriptor.MODE_READ_ONLY)
        val renderer = PdfRenderer(pfd)

        val idx = (pageNum - 1).coerceIn(0, renderer.pageCount - 1)
        val page = renderer.openPage(idx)

        val scale = 2.0f
        val w = (page.width * scale).toInt()
        val h = (page.height * scale).toInt()
        val bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
        bmp.eraseColor(Color.WHITE)
        page.render(bmp, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
        page.close()
        renderer.close()
        pfd.close()
        tmp.delete()

        val canvas = Canvas(bmp)
        val bgPaint = Paint().apply {
            color = Color.argb(235, 255, 255, 255)
            style = Paint.Style.FILL
        }
        val textPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.argb(255, 215, 15, 15)
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            textSize = (w * 0.028f).coerceAtLeast(32f)
        }

        val wmText = "ALFI-DELFI  |  ${state.studentName}  |  MOBILE: ${state.mobile}"
        while (textPaint.measureText(wmText) > w - 36f && textPaint.textSize > 18f) {
            textPaint.textSize -= 2f
        }

        val stripH = textPaint.textSize + 24f
        canvas.drawRect(0f, 0f, w.toFloat(), stripH, bgPaint)
        canvas.drawRect(0f, h - stripH, w.toFloat(), h.toFloat(), bgPaint)

        canvas.drawText(wmText, 18f, textPaint.textSize + 8f, textPaint)
        canvas.drawText(wmText, 18f, h - 14f, textPaint)

        val diagPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.argb(105, 215, 15, 15)
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            textSize = (w * 0.052f).coerceAtLeast(48f)
        }
        val diagText = "ALFI-DELFI • ${state.studentName} • ${state.mobile}"
        while (diagPaint.measureText(diagText) > w * 0.90f && diagPaint.textSize > 24f) {
            diagPaint.textSize -= 3f
        }
        canvas.save()
        canvas.rotate(-28f, w / 2f, h / 2f)
        val tw = diagPaint.measureText(diagText)
        canvas.drawText(diagText, (w - tw) / 2f, h / 2f, diagPaint)
        canvas.restore()

        val out = ByteArrayOutputStream()
        bmp.compress(Bitmap.CompressFormat.PNG, 92, out)
        bmp.recycle()
        out.toByteArray()
    }

    private fun buildTopBannerHtml(state: LicenseState): String {
        val badgeBg = if (state.licensed) "#14532d" else "#78350f"
        val badgeFg = if (state.licensed) "#86efac" else "#fde68a"
        return """
        <style>
          * { -webkit-user-select: none !important; user-select: none !important; }
          .alfi-bar {
            position: sticky; top: 0; z-index: 9999; background: #0b192c; color: #fff;
            padding: 10px 12px; border-bottom: 2px solid #f59e0b; font-family: sans-serif; font-size: 13px;
            display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 6px;
          }
          .alfi-bar a {
            background: #1e3a5f; color: #fff; border: 1px solid #38bdf8; border-radius: 6px;
            padding: 6px 10px; text-decoration: none; font-weight: bold; font-size: 12px;
          }
        </style>
        <div class="alfi-bar">
          <div>
            <strong>ALFI-DELFI</strong> &bull;
            <span style="background:$badgeBg;color:$badgeFg;padding:3px 8px;border-radius:12px;font-weight:bold;">${state.statusText}</span><br>
            Student: <strong style="color:#fde68a;">${state.studentName}</strong> &bull;
            Mobile: <strong style="color:#fde68a;">${state.mobile}</strong> &bull;
            Device: <strong>${state.deviceCode}</strong>
          </div>
          <div style="display:flex; gap:6px;">
            <a href="https://appassets.alfidelfi.local/course/index.html">Menu</a>
            <a href="https://appassets.alfidelfi.local/activate">Activate</a>
          </div>
        </div>
        """.trimIndent()
    }

    private fun buildPdfViewerHtml(pdfName: String, pdfRel: String, totalPages: Int, state: LicenseState): String {
        val cards = StringBuilder()
        for (p in 1..totalPages) {
            cards.append(
                "<div style='background:#fff;margin-bottom:14px;border-radius:6px;overflow:hidden;'>" +
                "<div style='background:#0f172a;color:#94a3b8;font-size:12px;padding:4px 8px;text-align:right;'>$pdfName &bull; Page $p of $totalPages</div>" +
                "<img src='https://appassets.alfidelfi.local/render-page/$p/$pdfRel' style='width:100%;display:block;' loading='lazy' />" +
                "</div>"
            )
        }
        return """
        <!DOCTYPE html>
        <html>
        <head><meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=3.0"></head>
        <body style="margin:0;background:#1e293b;font-family:sans-serif;">
          ${buildTopBannerHtml(state)}
          <div style="padding:10px;">$cards</div>
        </body>
        </html>
        """.trimIndent()
    }

    private fun buildActivateHtml(state: LicenseState, notice: String): String {
        val noteHtml = if (notice.isNotEmpty()) "<p style='color:#fde68a;font-weight:bold;'>$notice</p>" else ""
        return """
        <!DOCTYPE html>
        <html>
        <head><meta name="viewport" content="width=device-width, initial-scale=1.0"></head>
        <body style="margin:0;background:#0b1120;color:#fff;font-family:sans-serif;padding:18px;">
          <div style="max-width:460px;margin:10px auto;background:#111827;border:1px solid #334155;border-radius:12px;padding:20px;">
            <h2 style="color:#38bdf8;margin-top:0;">Alfi-Delfi Marine Engineering</h2>
            $noteHtml
            <p style="font-size:14px;color:#cbd5e1;line-height:1.5;">
              Send your <strong>Device Code</strong>, <strong>Full Name</strong>, and <strong>Mobile Number</strong> via WhatsApp to Stanley Henriques after payment to receive your License Key.
            </p>
            <div style="background:#0f172a;border:1px dashed #f59e0b;padding:12px;border-radius:8px;text-align:center;font-size:18px;font-weight:bold;color:#fde68a;margin:14px 0;">
              Device Code: ${state.deviceCode}
            </div>
            <label>Full Name (as registered):</label>
            <input id="inpName" type="text" placeholder="e.g. ROHAN SHARMA" style="width:100%;padding:10px;margin:6px 0 12px 0;border-radius:8px;border:1px solid #334155;background:#0b1120;color:#fff;box-sizing:border-box;" />
            <label>10-Digit Mobile Number:</label>
            <input id="inpMob" type="tel" placeholder="e.g. 9820123456" style="width:100%;padding:10px;margin:6px 0 12px 0;border-radius:8px;border:1px solid #334155;background:#0b1120;color:#fff;box-sizing:border-box;" />
            <label>Activation License Key:</label>
            <input id="inpKey" type="text" placeholder="ALFI-20261231-..." style="width:100%;padding:10px;margin:6px 0 14px 0;border-radius:8px;border:1px solid #334155;background:#0b1120;color:#fff;box-sizing:border-box;" />
            <button onclick="activateNow()" style="width:100%;padding:12px;background:#22c55e;color:#052e16;border:none;border-radius:8px;font-size:16px;font-weight:bold;">
              Unlock Full Course
            </button>
            <div id="msgBox" style="margin-top:12px;font-weight:bold;"></div>
            <a href="https://appassets.alfidelfi.local/course/index.html" style="display:inline-block;margin-top:16px;color:#38bdf8;text-decoration:none;">&larr; Back to Surveyor Menu</a>
          </div>
          <script>
            function activateNow() {
              const res = JSON.parse(AlfiAndroid.activateKey(
                document.getElementById('inpName').value,
                document.getElementById('inpMob').value,
                document.getElementById('inpKey').value
              ));
              const box = document.getElementById('msgBox');
              box.style.color = res.ok ? '#4ade80' : '#f87171';
              box.textContent = res.message;
            }
          </script>
        </body>
        </html>
        """.trimIndent()
    }

    inner class CourseBridge {
        @JavascriptInterface
        fun activateKey(name: String, mobile: String, key: String): String {
            val (ok, msg) = verifyAndUnlock(name, mobile, key)
            if (ok) {
                getSharedPreferences("alfi_license", Context.MODE_PRIVATE).edit()
                    .putString("name", normalizeStudentName(name))
                    .putString("mobile", mobile.trim())
                    .putString("key", key.trim())
                    .apply()
            }
            return JSONObject().put("ok", ok).put("message", if (ok) "$msg — Tap Back to Surveyor Menu!" else msg).toString()
        }
    }

    private fun empty404(): WebResourceResponse =
        WebResourceResponse("text/plain", "UTF-8", 404, "Not Found", emptyMap(), ByteArrayInputStream(ByteArray(0)))

    private fun sha256(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(data)

    private fun hexToBytes(hex: String): ByteArray {
        val clean = hex.trim()
        return ByteArray(clean.length / 2) { i ->
            clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    private fun decodeBase32(input: String): ByteArray {
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        val clean = input.trim().uppercase(Locale.US).replace("=", "")
        val out = ByteArrayOutputStream()
        var buffer = 0
        var bitsLeft = 0
        for (ch in clean) {
            val valIdx = alphabet.indexOf(ch)
            if (valIdx < 0) continue
            buffer = (buffer shl 5) or valIdx
            bitsLeft += 5
            if (bitsLeft >= 8) {
                out.write((buffer shr (bitsLeft - 8)) and 0xFF)
                bitsLeft -= 8
            }
        }
        return out.toByteArray()
    }
}
