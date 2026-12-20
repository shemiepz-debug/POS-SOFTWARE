package kw.postracker

import android.content.ContentValues
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.os.Environment
import android.print.PrintManager
import android.provider.MediaStore
import android.view.View
import android.view.WindowManager
import android.webkit.*
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.webkit.WebViewAssetLoader

class MainActivity : AppCompatActivity() {
    private lateinit var web: WebView
    private val fixedServerUrl = "https://pos-software-production-2ea4918b.up.railway.app"
    private var chooserCallback: ValueCallback<Array<Uri>>? = null

    private val chooser = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        chooserCallback?.onReceiveValue(WebChromeClient.FileChooserParams.parseResult(r.resultCode, r.data))
        chooserCallback = null
    }

    inner class Bridge {
        @JavascriptInterface
        fun getServerUrl(): String = fixedServerUrl

        @JavascriptInterface
        fun saveFile(name: String, mime: String, content: String) {
            try {
                val safeName = name.substringAfterLast('/').substringAfterLast('\\').ifBlank { "pos_export.txt" }
                val v = ContentValues().apply {
                    put(MediaStore.Downloads.DISPLAY_NAME, safeName)
                    put(MediaStore.Downloads.MIME_TYPE, mime)
                    put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/POS Tracker")
                }
                val uri = contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, v)!!
                contentResolver.openOutputStream(uri)!!.use { it.write(content.toByteArray(Charsets.UTF_8)) }
                toast("Saved to Downloads/POS Tracker/$safeName")
            } catch (e: Exception) {
                toast("Save failed: ${e.message}")
            }
        }

        @JavascriptInterface
        fun printPage() = runOnUiThread {
            val pm = getSystemService(PRINT_SERVICE) as PrintManager
            pm.print("POS Receipt", web.createPrintDocumentAdapter("POS Receipt"), null)
        }

        @JavascriptInterface
        fun sendEmail(to: String, subject: String, body: String) = runOnUiThread {
            try {
                val recipients = to.split(",", ";").map { it.trim() }.filter { it.isNotEmpty() }.toTypedArray()
                val intent = Intent(Intent.ACTION_SENDTO).apply {
                    data = Uri.parse("mailto:")
                    putExtra(Intent.EXTRA_EMAIL, recipients)
                    putExtra(Intent.EXTRA_SUBJECT, subject)
                    putExtra(Intent.EXTRA_TEXT, body)
                }
                startActivity(Intent.createChooser(intent, "Send Owner Report"))
            } catch (e: Exception) {
                toast("No email app found: ${e.message}")
            }
        }

        @JavascriptInterface
        fun setKioskMode(enabled: Boolean) = runOnUiThread {
            try {
                if (enabled) startLockTask() else stopLockTask()
            } catch (_: Exception) {
                // Screen pinning requires user confirmation or device-owner mode
            }
        }

        @JavascriptInterface
        fun exitApp() = runOnUiThread {
            try { stopLockTask() } catch (_: Exception) {}
            finishAffinity()
        }
    }

    private fun toast(m: String) = runOnUiThread { Toast.makeText(this, m, Toast.LENGTH_LONG).show() }

    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON or WindowManager.LayoutParams.FLAG_SECURE)
        val loader = WebViewAssetLoader.Builder()
            .addPathHandler("/assets/", WebViewAssetLoader.AssetsPathHandler(this)).build()
        web = WebView(this).apply {
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            settings.setSupportZoom(false)
            settings.builtInZoomControls = false
            overScrollMode = View.OVER_SCROLL_NEVER
            addJavascriptInterface(Bridge(), "AndroidBridge")
            webViewClient = object : WebViewClient() {
                override fun shouldInterceptRequest(v: WebView, r: WebResourceRequest) =
                    loader.shouldInterceptRequest(r.url)
            }
            webChromeClient = object : WebChromeClient() {
                override fun onShowFileChooser(w: WebView, cb: ValueCallback<Array<Uri>>, p: FileChooserParams): Boolean {
                    chooserCallback?.onReceiveValue(null)
                    chooserCallback = cb
                    chooser.launch(p.createIntent())
                    return true
                }
            }
            loadUrl("https://appassets.androidplatform.net/assets/index.html")
        }
        setContentView(web)
        enterImmersive()
    }

    private fun enterImmersive() {
        @Suppress("DEPRECATION")
        window.decorView.systemUiVisibility =
            View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY or
            View.SYSTEM_UI_FLAG_FULLSCREEN or
            View.SYSTEM_UI_FLAG_HIDE_NAVIGATION or
            View.SYSTEM_UI_FLAG_LAYOUT_STABLE
    }

    override fun onWindowFocusChanged(f: Boolean) {
        super.onWindowFocusChanged(f)
        if (f) enterImmersive()
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        web.evaluateJavascript(
            "(function(){ if (window.__posBackPressed) { window.__posBackPressed(); return 'handled'; } return 'default'; })()"
        ) { res ->
            if (res == null || !res.contains("handled")) {
                if (web.canGoBack()) web.goBack() else super.onBackPressed()
            }
        }
    }
}
