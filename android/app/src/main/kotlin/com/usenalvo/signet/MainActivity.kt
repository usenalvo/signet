package com.usenalvo.signet

import android.Manifest
import android.app.Activity
import android.appwidget.AppWidgetManager
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.ComponentName
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Bundle
import android.os.PersistableBundle
import android.view.WindowManager
import android.webkit.JavascriptInterface
import android.webkit.PermissionRequest
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Toast
import androidx.webkit.WebViewAssetLoader

/**
 * Signet for Android: the web app from ../web, served from the APK's assets
 * through WebViewAssetLoader so it runs in a secure https origin. Nothing is
 * fetched from the network (see AndroidManifest.xml). The page gets a small bridge (SignetNative) for the
 * things a WebView can't do: saving files, a sensitive clipboard, and the
 * home-screen widget.
 */
class MainActivity : Activity() {
    private lateinit var web: WebView
    private var pendingPermission: PermissionRequest? = null
    private var fileCallback: ValueCallback<Array<Uri>>? = null
    private var pendingSave: Pair<String, String>? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Keep codes out of screenshots and the recent-apps preview.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)

        val assets = WebViewAssetLoader.Builder()
            .addPathHandler("/", WebViewAssetLoader.AssetsPathHandler(this))
            .build()

        // chrome://inspect for debug builds only.
        if (applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE != 0) WebView.setWebContentsDebuggingEnabled(true)
        web = WebView(this)
        web.setOnApplyWindowInsetsListener { v, insets ->
            val bars = insets.getInsets(android.view.WindowInsets.Type.systemBars() or android.view.WindowInsets.Type.ime())
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }
        setContentView(web)

        web.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            allowFileAccess = false
            allowContentAccess = false
            mediaPlaybackRequiresUserGesture = false
        }
        web.webViewClient = object : WebViewClient() {
            override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): WebResourceResponse? =
                assets.shouldInterceptRequest(request.url)

            // The app never navigates away from itself.
            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest) =
                request.url.host != ORIGIN_HOST
        }
        web.webChromeClient = object : WebChromeClient() {
            override fun onPermissionRequest(request: PermissionRequest) {
                if (PermissionRequest.RESOURCE_VIDEO_CAPTURE !in request.resources) return request.deny()
                if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
                    request.grant(arrayOf(PermissionRequest.RESOURCE_VIDEO_CAPTURE))
                } else {
                    pendingPermission = request
                    requestPermissions(arrayOf(Manifest.permission.CAMERA), REQ_CAMERA)
                }
            }

            override fun onShowFileChooser(view: WebView, callback: ValueCallback<Array<Uri>>, params: FileChooserParams): Boolean {
                fileCallback?.onReceiveValue(null)
                fileCallback = callback
                val pick = Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType(if (params.acceptTypes.any { it.startsWith("image/") }) "image/*" else "*/*")
                startActivityForResult(pick, REQ_OPEN)
                return true
            }
        }
        web.addJavascriptInterface(Bridge(), "SignetNative")
        if (savedInstanceState == null) web.loadUrl("https://$ORIGIN_HOST/web/index.html") else web.restoreState(savedInstanceState)
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        web.saveState(outState)
    }

    override fun onRequestPermissionsResult(requestCode: Int, permissions: Array<out String>, results: IntArray) {
        if (requestCode != REQ_CAMERA) return
        val req = pendingPermission ?: return
        pendingPermission = null
        if (results.firstOrNull() == PackageManager.PERMISSION_GRANTED) req.grant(arrayOf(PermissionRequest.RESOURCE_VIDEO_CAPTURE)) else req.deny()
    }

    @Deprecated("Uses the platform result API to avoid an AndroidX Activity dependency.")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        when (requestCode) {
            REQ_OPEN -> {
                fileCallback?.onReceiveValue(if (resultCode == RESULT_OK && data?.data != null) arrayOf(data.data!!) else null)
                fileCallback = null
            }
            REQ_SAVE -> {
                val (_, content) = pendingSave ?: return
                pendingSave = null
                val uri = data?.data
                if (resultCode != RESULT_OK || uri == null) return
                contentResolver.openOutputStream(uri, "wt")?.use { it.write(content.toByteArray(Charsets.UTF_8)) }
                Toast.makeText(this, "Saved", Toast.LENGTH_SHORT).show()
            }
        }
    }

    @Suppress("unused")
    inner class Bridge {
        @JavascriptInterface
        fun saveFile(name: String, mime: String, content: String) = runOnUiThread {
            pendingSave = name to content
            val create = Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                .setType(if (mime.isBlank()) "application/octet-stream" else mime)
                .putExtra(Intent.EXTRA_TITLE, name)
            startActivityForResult(create, REQ_SAVE)
        }

        @JavascriptInterface
        fun copy(text: String) {
            val clip = ClipData.newPlainText("Signet code", text)
            // Android 13+: keep the code out of the clipboard preview and keyboard suggestions.
            clip.description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
            getSystemService(ClipboardManager::class.java).setPrimaryClip(clip)
        }

        @JavascriptInterface
        fun clearClipboardIf(text: String): Boolean {
            val cm = getSystemService(ClipboardManager::class.java)
            val current = cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString()
            if (current != text) return false
            cm.clearPrimaryClip()
            return true
        }

        @JavascriptInterface
        fun setWidgetAccounts(json: String) {
            WidgetStore.save(this@MainActivity, json)
            val mgr = AppWidgetManager.getInstance(this@MainActivity)
            val ids = mgr.getAppWidgetIds(ComponentName(this@MainActivity, CodesWidget::class.java))
            CodesWidget.render(this@MainActivity, mgr, ids, revealed = false)
        }
    }

    companion object {
        const val ORIGIN_HOST = WebViewAssetLoader.DEFAULT_DOMAIN
        private const val REQ_CAMERA = 1
        private const val REQ_OPEN = 2
        private const val REQ_SAVE = 3
    }
}
