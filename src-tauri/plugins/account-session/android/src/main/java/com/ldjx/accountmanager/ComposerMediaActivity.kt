package com.ldjx.accountmanager

import android.app.Activity
import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Matrix
import android.media.ExifInterface
import android.net.Uri
import android.os.Bundle
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.util.Base64
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.FileProvider
import app.tauri.plugin.JSArray
import app.tauri.plugin.JSObject
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlin.concurrent.thread
import kotlin.math.roundToInt

/**
 * Serializes bridge callback state and the pending-capture record so a
 * consume racing a fresh pick cannot clear the new pick's record.
 */
internal val composerMediaStateLock = Any()

/**
 * Bridge between AccountSessionPlugin commands and ComposerMediaActivity,
 * mirroring QrScannerBridge. The callback receives the plugin result
 * object ({items, errors}) or an error message to reject with.
 */
object ComposerMediaBridge {
    private var pendingCallback: ((JSObject?, String?) -> Unit)? = null
    private var pendingGeneration = 0L
    private var nextGeneration = 0L

    /** True while a pick is in flight in this process. */
    @Volatile
    var isActive: Boolean = false
        private set

    /**
     * Registers [cb] as the current pick and returns its generation token.
     * Only a complete() carrying the current generation is delivered, so a
     * superseded activity finishing late cannot hand its result to the
     * newer pick's callback.
     */
    fun setCallback(cb: (JSObject?, String?) -> Unit): Long {
        val (generation, previous) = synchronized(composerMediaStateLock) {
            val gen = ++nextGeneration
            val prev = pendingCallback
            pendingCallback = cb
            pendingGeneration = gen
            isActive = true
            gen to prev
        }
        // A superseded pick resolves as cancelled (empty, no errors).
        previous?.invoke(ComposerMediaProcessor.emptyResult(), null)
        return generation
    }

    fun hasPendingCallback(generation: Long): Boolean =
        synchronized(composerMediaStateLock) {
            pendingCallback != null && pendingGeneration == generation
        }

    fun complete(generation: Long, result: JSObject?, error: String?) {
        val cb = synchronized(composerMediaStateLock) {
            if (pendingGeneration != generation) {
                null
            } else {
                val current = pendingCallback
                pendingCallback = null
                pendingGeneration = 0L
                isActive = false
                current
            }
        }
        cb?.invoke(result, error)
    }
}

class ComposerMediaFileProvider : FileProvider()

/**
 * Persists the in-flight camera capture path so the photo can be
 * recovered via consumePendingComposerCapture when the app process is
 * reclaimed while the system camera is in the foreground.
 */
internal object ComposerMediaStore {
    private const val PREFS_NAME = "maam_composer_media"
    private const val KEY_PENDING_CAPTURE_PATH = "pending_capture_path"

    fun savePendingCapture(context: Context, file: File) {
        // commit(), not apply(): the process may be killed behind the
        // camera before an async write would flush.
        synchronized(composerMediaStateLock) {
            context.applicationContext
                .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_PENDING_CAPTURE_PATH, file.absolutePath)
                .commit()
        }
    }

    fun clearPendingCapture(context: Context) {
        synchronized(composerMediaStateLock) {
            context.applicationContext
                .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .remove(KEY_PENDING_CAPTURE_PATH)
                .commit()
        }
    }

    /**
     * Clears the record only if it still points at [file], so cleanup for
     * an older capture can never wipe a newer pick's pending record.
     */
    fun clearPendingCaptureIfMatches(context: Context, file: File) {
        synchronized(composerMediaStateLock) {
            val prefs = context.applicationContext
                .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            if (prefs.getString(KEY_PENDING_CAPTURE_PATH, null) == file.absolutePath) {
                prefs.edit().remove(KEY_PENDING_CAPTURE_PATH).commit()
            }
        }
    }

    fun pendingCaptureFile(context: Context): File? {
        val path = synchronized(composerMediaStateLock) {
            context.applicationContext
                .getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getString(KEY_PENDING_CAPTURE_PATH, null)
        }?.takeIf { it.isNotBlank() } ?: return null
        return File(path)
    }
}

internal class ComposerMediaException(message: String) : Exception(message)

/**
 * Turns picked/captured media into PickedLocalAttachment-shaped JSObjects.
 * Images are re-encoded as JPEG (long edge <= 2048, quality 85) with EXIF
 * orientation applied; re-encoding also strips EXIF/location metadata.
 * Undecodable images (e.g. some HEIC) fall back to the original bytes
 * when they fit the 50MB inline limit. Videos are passed through.
 */
internal object ComposerMediaProcessor {
    private const val MAX_EDGE = 2048
    private const val JPEG_QUALITY = 85
    private const val MAX_BYTES = 50L * 1024 * 1024
    private const val PREVIEW_MAX_BYTES = 12 * 1024 * 1024

    fun emptyResult(): JSObject = resultOf(emptyList(), emptyList())

    fun resultOf(items: List<JSObject>, errors: List<String>): JSObject {
        val itemsArr = JSArray()
        items.forEach { itemsArr.put(it) }
        val errorsArr = JSArray()
        errors.forEach { errorsArr.put(it) }
        return JSObject().apply {
            put("items", itemsArr)
            put("errors", errorsArr)
        }
    }

    fun processUri(context: Context, uri: Uri, index: Int): JSObject {
        val resolver = context.contentResolver
        var displayName: String? = null
        runCatching {
            resolver.query(
                uri,
                arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE),
                null,
                null,
                null,
            )?.use { cursor ->
                if (cursor.moveToFirst()) {
                    displayName = cursor.getString(0)
                }
            }
        }
        val mime = resolver.getType(uri)?.lowercase(Locale.ROOT)
            ?: inferMime(displayName)
        return when {
            mime == "image/gif" -> {
                // Pass GIFs through untouched so animation survives;
                // decoding would keep only the first frame.
                val name = displayName?.takeIf { it.isNotBlank() } ?: gifName(index)
                val bytes = resolver.openInputStream(uri)?.let { readCapped(it, MAX_BYTES) }
                    ?: throw ComposerMediaException(
                        AccountSessionLanguage.text(
                            "GIF「$name」超过 50MB，已跳过",
                            "GIF \"$name\" exceeds 50MB and was skipped",
                        )
                    )
                mediaItem(
                    name,
                    "image/gif",
                    bytes,
                    includePreview = bytes.size <= PREVIEW_MAX_BYTES,
                )
            }
            mime.startsWith("image/") -> {
                val bytes = resolver.openInputStream(uri)?.let { readCapped(it, MAX_BYTES) }
                if (bytes != null) {
                    processImageBytes(bytes, displayName, mime, index)
                } else {
                    // Original exceeds the inline limit: decode sampled
                    // from the stream and compress; no byte fallback.
                    processImageStream({ resolver.openInputStream(uri) }, index)
                }
            }
            mime.startsWith("video/") -> {
                val name = displayName?.takeIf { it.isNotBlank() } ?: videoName(index, mime)
                val bytes = resolver.openInputStream(uri)?.let { readCapped(it, MAX_BYTES) }
                    ?: throw ComposerMediaException(
                        AccountSessionLanguage.text(
                            "视频「$name」超过 50MB，已跳过",
                            "Video \"$name\" exceeds 50MB and was skipped",
                        )
                    )
                mediaItem(name, mime, bytes, includePreview = false)
            }
            else -> {
                val name = displayName?.takeIf { it.isNotBlank() } ?: "file.bin"
                val bytes = resolver.openInputStream(uri)?.let { readCapped(it, MAX_BYTES) }
                    ?: throw ComposerMediaException(
                        AccountSessionLanguage.text(
                            "文件「$name」超过 50MB，已跳过",
                            "File \"$name\" exceeds 50MB and was skipped",
                        )
                    )
                mediaItem(name, mime, bytes, includePreview = false)
            }
        }
    }

    /** Camera capture temp file (JPEG from the system camera). */
    fun processFile(file: File, index: Int): JSObject {
        return if (file.length() > MAX_BYTES) {
            processImageStream({ file.inputStream() }, index)
        } else {
            processImageBytes(file.readBytes(), imageName(index), "image/jpeg", index)
        }
    }

    /** Thumbnail-bitmap fallback for cameras that ignore EXTRA_OUTPUT. */
    fun processBitmap(bitmap: Bitmap, index: Int): JSObject {
        return encodeJpegItem(bitmap, ExifInterface.ORIENTATION_NORMAL, index)
    }

    private fun processImageBytes(
        bytes: ByteArray,
        originalName: String?,
        originalMime: String,
        index: Int,
    ): JSObject {
        try {
            val orientation = runCatching {
                ExifInterface(ByteArrayInputStream(bytes)).getAttributeInt(
                    ExifInterface.TAG_ORIENTATION,
                    ExifInterface.ORIENTATION_NORMAL,
                )
            }.getOrDefault(ExifInterface.ORIENTATION_NORMAL)
            val bitmap = decodeSampled(bytes)
                ?: throw ComposerMediaException(
                    AccountSessionLanguage.text("无法解码这张图片", "Could not decode this image")
                )
            return encodeJpegItem(bitmap, orientation, index)
        } catch (t: Throwable) {
            if (bytes.size.toLong() <= MAX_BYTES) {
                val name = originalName?.takeIf { it.isNotBlank() } ?: imageName(index)
                return mediaItem(
                    name,
                    originalMime,
                    bytes,
                    includePreview = bytes.size <= PREVIEW_MAX_BYTES,
                )
            }
            throw t
        }
    }

    private fun processImageStream(openStream: () -> InputStream?, index: Int): JSObject {
        val orientation = runCatching {
            openStream()?.use { stream ->
                ExifInterface(stream).getAttributeInt(
                    ExifInterface.TAG_ORIENTATION,
                    ExifInterface.ORIENTATION_NORMAL,
                )
            }
        }.getOrNull() ?: ExifInterface.ORIENTATION_NORMAL
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        openStream()?.use { BitmapFactory.decodeStream(it, null, bounds) }
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0) {
            throw ComposerMediaException(
                AccountSessionLanguage.text("无法解码这张图片", "Could not decode this image")
            )
        }
        val opts = BitmapFactory.Options().apply {
            inSampleSize = sampleSizeFor(bounds.outWidth, bounds.outHeight)
        }
        val bitmap = openStream()?.use { BitmapFactory.decodeStream(it, null, opts) }
            ?: throw ComposerMediaException(
                AccountSessionLanguage.text("无法解码这张图片", "Could not decode this image")
            )
        return encodeJpegItem(bitmap, orientation, index)
    }

    private fun decodeSampled(bytes: ByteArray): Bitmap? {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
        val opts = BitmapFactory.Options().apply {
            inSampleSize = sampleSizeFor(bounds.outWidth, bounds.outHeight)
        }
        return BitmapFactory.decodeByteArray(bytes, 0, bytes.size, opts)
    }

    /** Sample so the decoded long edge lands at most ~3072px. */
    private fun sampleSizeFor(width: Int, height: Int): Int {
        var sample = 1
        var longEdge = maxOf(width, height)
        while (longEdge / 2 > MAX_EDGE * 3 / 4) {
            longEdge /= 2
            sample *= 2
        }
        return sample
    }

    private fun encodeJpegItem(source: Bitmap, orientation: Int, index: Int): JSObject {
        var bitmap = applyOrientation(source, orientation)
        bitmap = scaleToMaxEdge(bitmap)
        bitmap = flattenAlpha(bitmap)
        val out = ByteArrayOutputStream()
        val ok = bitmap.compress(Bitmap.CompressFormat.JPEG, JPEG_QUALITY, out)
        bitmap.recycle()
        if (!ok) {
            throw ComposerMediaException(
                AccountSessionLanguage.text("图片压缩失败", "Failed to compress image")
            )
        }
        return mediaItem(imageName(index), "image/jpeg", out.toByteArray(), includePreview = true)
    }

    private fun applyOrientation(source: Bitmap, orientation: Int): Bitmap {
        val matrix = Matrix()
        when (orientation) {
            ExifInterface.ORIENTATION_FLIP_HORIZONTAL -> matrix.postScale(-1f, 1f)
            ExifInterface.ORIENTATION_ROTATE_180 -> matrix.postRotate(180f)
            ExifInterface.ORIENTATION_FLIP_VERTICAL -> matrix.postScale(1f, -1f)
            ExifInterface.ORIENTATION_TRANSPOSE -> {
                matrix.postRotate(90f)
                matrix.postScale(-1f, 1f)
            }
            ExifInterface.ORIENTATION_ROTATE_90 -> matrix.postRotate(90f)
            ExifInterface.ORIENTATION_TRANSVERSE -> {
                matrix.postRotate(270f)
                matrix.postScale(-1f, 1f)
            }
            ExifInterface.ORIENTATION_ROTATE_270 -> matrix.postRotate(270f)
            else -> return source
        }
        val rotated = Bitmap.createBitmap(source, 0, 0, source.width, source.height, matrix, true)
        if (rotated !== source) source.recycle()
        return rotated
    }

    private fun scaleToMaxEdge(source: Bitmap): Bitmap {
        val longEdge = maxOf(source.width, source.height)
        if (longEdge <= MAX_EDGE) return source
        val ratio = MAX_EDGE.toFloat() / longEdge.toFloat()
        val newWidth = (source.width * ratio).roundToInt().coerceAtLeast(1)
        val newHeight = (source.height * ratio).roundToInt().coerceAtLeast(1)
        val scaled = Bitmap.createScaledBitmap(source, newWidth, newHeight, true)
        if (scaled !== source) source.recycle()
        return scaled
    }

    private fun flattenAlpha(source: Bitmap): Bitmap {
        if (!source.hasAlpha()) return source
        val flattened = Bitmap.createBitmap(source.width, source.height, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(flattened)
        canvas.drawColor(Color.WHITE)
        canvas.drawBitmap(source, 0f, 0f, null)
        source.recycle()
        return flattened
    }

    private fun mediaItem(
        name: String,
        mime: String,
        bytes: ByteArray,
        includePreview: Boolean,
    ): JSObject {
        val base64 = Base64.encodeToString(bytes, Base64.NO_WRAP)
        return JSObject().apply {
            put("name", name)
            put("mimeType", mime)
            put("size", bytes.size.toLong())
            put("isBinary", true)
            put("dataBase64", base64)
            if (includePreview) {
                put("previewDataUrl", "data:$mime;base64,$base64")
            }
        }
    }

    /** Reads up to [cap] bytes; returns null when the stream exceeds it. */
    private fun readCapped(input: InputStream, cap: Long): ByteArray? {
        input.use { stream ->
            val out = ByteArrayOutputStream()
            val buffer = ByteArray(64 * 1024)
            var total = 0L
            while (true) {
                val read = stream.read(buffer)
                if (read < 0) break
                total += read
                if (total > cap) return null
                out.write(buffer, 0, read)
            }
            return out.toByteArray()
        }
    }

    private fun imageName(index: Int): String {
        val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
        return if (index <= 0) "IMG_$stamp.jpg" else "IMG_${stamp}_${index + 1}.jpg"
    }

    private fun gifName(index: Int): String {
        val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
        return if (index <= 0) "IMG_$stamp.gif" else "IMG_${stamp}_${index + 1}.gif"
    }

    private fun videoName(index: Int, mime: String): String {
        val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
        val ext = when (mime) {
            "video/quicktime" -> "mov"
            "video/webm" -> "webm"
            "video/x-matroska" -> "mkv"
            else -> "mp4"
        }
        return if (index <= 0) "VID_$stamp.$ext" else "VID_${stamp}_${index + 1}.$ext"
    }

    private fun inferMime(name: String?): String {
        val ext = name?.substringAfterLast('.', "")?.lowercase(Locale.ROOT).orEmpty()
        return when (ext) {
            "jpg", "jpeg" -> "image/jpeg"
            "png" -> "image/png"
            "webp" -> "image/webp"
            "gif" -> "image/gif"
            "bmp" -> "image/bmp"
            "avif" -> "image/avif"
            "heic" -> "image/heic"
            "heif" -> "image/heif"
            "mp4", "m4v" -> "video/mp4"
            "mov" -> "video/quicktime"
            "webm" -> "video/webm"
            "mkv" -> "video/x-matroska"
            else -> "application/octet-stream"
        }
    }
}

/**
 * Transparent trampoline activity for the composer "+" menu: launches the
 * system camera (ACTION_IMAGE_CAPTURE, no runtime camera permission) or
 * the system photo picker, processes the result off the UI thread, and
 * hands it back through ComposerMediaBridge.
 */
class ComposerMediaActivity : AppCompatActivity() {
    companion object {
        const val EXTRA_SOURCE = "source"
        const val EXTRA_MAX_COUNT = "maxCount"
        const val EXTRA_GENERATION = "generation"
        private const val STATE_LAUNCHED = "launched"
        private const val STATE_CAPTURE_PATH = "capturePath"
        private const val STATE_CAPTURE_URI = "captureUri"
    }

    private var finished = false
    private var processing = false
    private var launched = false
    private var generation = 0L
    private var captureFile: File? = null
    private var captureUri: Uri? = null

    private var cameraLauncher: ActivityResultLauncher<Intent>? = null
    private var albumSingleLauncher: ActivityResultLauncher<PickVisualMediaRequest>? = null
    private var albumMultiLauncher: ActivityResultLauncher<PickVisualMediaRequest>? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        AccountSessionLanguage.init(this)
        super.onCreate(savedInstanceState)
        AppLockGate.register(this)

        val source = intent?.getStringExtra(EXTRA_SOURCE) ?: "album"
        val maxCount = (intent?.getIntExtra(EXTRA_MAX_COUNT, 6) ?: 6).coerceIn(1, 6)
        launched = savedInstanceState?.getBoolean(STATE_LAUNCHED) ?: false
        generation = intent?.getLongExtra(EXTRA_GENERATION, 0L) ?: 0L
        savedInstanceState?.getString(STATE_CAPTURE_PATH)?.let { captureFile = File(it) }
        savedInstanceState?.getString(STATE_CAPTURE_URI)?.let { captureUri = Uri.parse(it) }

        // Register only the needed launcher, always in onCreate, so a
        // recreated activity (process reclaimed behind the camera/picker)
        // re-registers under the same key and still receives the result.
        try {
            when (source) {
                "camera" -> {
                    cameraLauncher = registerForActivityResult(
                        ActivityResultContracts.StartActivityForResult()
                    ) { result -> onCameraResult(result.resultCode, result.data) }
                    if (!launched) {
                        launched = true
                        launchCamera()
                    }
                }
                else -> {
                    if (maxCount <= 1) {
                        albumSingleLauncher = registerForActivityResult(
                            ActivityResultContracts.PickVisualMedia()
                        ) { uri -> onAlbumResult(listOfNotNull(uri)) }
                    } else {
                        albumMultiLauncher = registerForActivityResult(
                            ActivityResultContracts.PickMultipleVisualMedia(maxCount)
                        ) { uris -> onAlbumResult(uris) }
                    }
                    if (!launched) {
                        launched = true
                        val request = PickVisualMediaRequest(
                            ActivityResultContracts.PickVisualMedia.ImageAndVideo
                        )
                        albumSingleLauncher?.launch(request)
                        albumMultiLauncher?.launch(request)
                    }
                }
            }
        } catch (t: Throwable) {
            finishWithError(
                t.message ?: AccountSessionLanguage.text(
                    "无法打开相机或相册",
                    "Could not open the camera or photo picker",
                )
            )
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean(STATE_LAUNCHED, launched)
        captureFile?.let { outState.putString(STATE_CAPTURE_PATH, it.absolutePath) }
        captureUri?.let { outState.putString(STATE_CAPTURE_URI, it.toString()) }
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        // Once result processing has started the worker thread owns the
        // capture file; a back press must not delete it or double-complete.
        if (finished || processing) return
        // Only reachable before the camera/picker takes over; treat as cancel.
        cleanupCapture(clearPending = true, deleteFile = true)
        finishWithResult(ComposerMediaProcessor.emptyResult())
    }

    /**
     * Revokes the camera's URI grants and optionally clears this capture's
     * pending record (only if it is still ours) and deletes the temp file.
     * Every exit path goes through here so grants never leak.
     */
    private fun cleanupCapture(clearPending: Boolean, deleteFile: Boolean) {
        captureUri?.let { uri ->
            runCatching {
                revokeUriPermission(
                    uri,
                    Intent.FLAG_GRANT_WRITE_URI_PERMISSION or
                        Intent.FLAG_GRANT_READ_URI_PERMISSION,
                )
            }
        }
        captureFile?.let { file ->
            if (clearPending) {
                ComposerMediaStore.clearPendingCaptureIfMatches(this, file)
            }
            if (deleteFile) {
                runCatching { file.delete() }
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun launchCamera() {
        try {
            launchCameraInternal()
        } catch (t: Throwable) {
            // getUriForFile / launcher.launch failures must not leave a
            // pending record, temp file, or URI grants behind.
            cleanupCapture(clearPending = true, deleteFile = true)
            finishWithError(
                t.message ?: AccountSessionLanguage.text(
                    "无法打开相机",
                    "Could not open the camera",
                )
            )
        }
    }

    @Suppress("DEPRECATION")
    private fun launchCameraInternal() {
        val dir = File(cacheDir, "composer-media").apply { mkdirs() }
        val file = File(dir, "capture_${System.currentTimeMillis()}.jpg")
        captureFile = file
        ComposerMediaStore.savePendingCapture(this, file)
        val uri = FileProvider.getUriForFile(this, "$packageName.mediaprovider", file)
        captureUri = uri
        val intent = Intent(MediaStore.ACTION_IMAGE_CAPTURE).apply {
            putExtra(MediaStore.EXTRA_OUTPUT, uri)
            addFlags(
                Intent.FLAG_GRANT_WRITE_URI_PERMISSION or
                    Intent.FLAG_GRANT_READ_URI_PERMISSION
            )
            clipData = ClipData.newRawUri("composer-capture", uri)
        }
        if (intent.resolveActivity(packageManager) == null) {
            cleanupCapture(clearPending = true, deleteFile = true)
            finishWithError(
                AccountSessionLanguage.text("未找到可用的相机应用", "No camera app found")
            )
            return
        }
        // Some OEM cameras ignore the ClipData grant; grant explicitly.
        runCatching {
            packageManager.queryIntentActivities(intent, PackageManager.MATCH_DEFAULT_ONLY)
                .forEach { info ->
                    grantUriPermission(
                        info.activityInfo.packageName,
                        uri,
                        Intent.FLAG_GRANT_WRITE_URI_PERMISSION or
                            Intent.FLAG_GRANT_READ_URI_PERMISSION,
                    )
                }
        }
        val launcher = cameraLauncher
        if (launcher == null) {
            cleanupCapture(clearPending = true, deleteFile = true)
            finishWithError(
                AccountSessionLanguage.text("无法打开相机", "Could not open the camera")
            )
            return
        }
        launcher.launch(intent)
    }

    private fun onCameraResult(resultCode: Int, data: Intent?) {
        if (finished || processing) return
        val file = captureFile ?: ComposerMediaStore.pendingCaptureFile(this)
        if (captureFile == null) captureFile = file
        if (resultCode != Activity.RESULT_OK) {
            cleanupCapture(clearPending = true, deleteFile = true)
            finishWithResult(ComposerMediaProcessor.emptyResult())
            return
        }
        if (!ComposerMediaBridge.hasPendingCallback(generation)) {
            // Process was reclaimed behind the camera and recreated here
            // (or this pick was superseded): keep the pending record and
            // file so the frontend's startup consumePendingComposerCapture
            // can recover the photo; only the URI grants are released.
            cleanupCapture(clearPending = false, deleteFile = false)
            finished = true
            finish()
            return
        }
        processing = true
        val dataUri = data?.data
        @Suppress("DEPRECATION")
        val thumbnail = runCatching { data?.extras?.get("data") as? Bitmap }.getOrNull()
        thread {
            // Some OEM cameras finish writing EXTRA_OUTPUT slightly
            // after delivering RESULT_OK; give the file a brief chance.
            if (file != null) {
                var waitedMs = 0
                while ((!file.isFile || file.length() <= 0L) && waitedMs < 1000) {
                    Thread.sleep(100)
                    waitedMs += 100
                }
            }
            val result = try {
                val item = when {
                    file != null && file.isFile && file.length() > 0 ->
                        ComposerMediaProcessor.processFile(file, 0)
                    dataUri != null -> ComposerMediaProcessor.processUri(this, dataUri, 0)
                    thumbnail != null -> ComposerMediaProcessor.processBitmap(thumbnail, 0)
                    else -> throw ComposerMediaException(
                        AccountSessionLanguage.text(
                            "拍照失败，未获取到照片",
                            "The camera did not return a photo",
                        )
                    )
                }
                ComposerMediaProcessor.resultOf(listOf(item), emptyList())
            } catch (t: Throwable) {
                ComposerMediaProcessor.resultOf(
                    emptyList(),
                    listOf(
                        t.message ?: AccountSessionLanguage.text(
                            "处理照片失败",
                            "Failed to process the photo",
                        )
                    ),
                )
            }
            cleanupCapture(clearPending = true, deleteFile = true)
            runOnUiThread { finishWithResult(result) }
        }
    }

    private fun onAlbumResult(uris: List<Uri>) {
        if (finished || processing) return
        if (uris.isEmpty()) {
            finishWithResult(ComposerMediaProcessor.emptyResult())
            return
        }
        processing = true
        thread {
            val items = mutableListOf<JSObject>()
            val errors = mutableListOf<String>()
            uris.forEachIndexed { index, uri ->
                try {
                    items.add(ComposerMediaProcessor.processUri(this, uri, index))
                } catch (t: Throwable) {
                    errors.add(
                        t.message ?: AccountSessionLanguage.text(
                            "处理所选媒体失败",
                            "Failed to process the selected media",
                        )
                    )
                }
            }
            val result = ComposerMediaProcessor.resultOf(items, errors)
            runOnUiThread { finishWithResult(result) }
        }
    }

    private fun finishWithResult(result: JSObject) {
        if (finished) return
        finished = true
        ComposerMediaBridge.complete(generation, result, null)
        finish()
    }

    private fun finishWithError(message: String) {
        if (finished) return
        finished = true
        ComposerMediaBridge.complete(generation, null, message)
        finish()
    }
}
