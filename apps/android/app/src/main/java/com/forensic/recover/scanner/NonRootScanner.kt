// Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
package com.forensic.recover.scanner

import android.content.ContentUris
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.MediaStore
import java.io.File
import java.io.RandomAccessFile
import java.security.MessageDigest

data class AndroidCandidate(
    val id: String,
    val title: String,
    val origin: String,
    val detectedExt: String,
    val sizeBytes: Long,
    val confidence: String,
    val sha256Prefix: String,
    val contentUri: Uri? = null,
    val filePath: String? = null,
    val jniItemId: String? = null,
    val jniSourcePath: String? = null,
    val jniOutDir: String? = null
)

/**
 * Non-root forensic scanner for Android (minSdk 26+):
 * - Queries MediaStore including IS_TRASHED / IS_PENDING (API 29+)
 * - Scans `.trashed-*` files, accessible `Android/data/<pkg>/cache`, and `LOST.DIR`
 * - Validates actual magic headers rather than trusting missing/renamed file extensions.
 */
object NonRootScanner {
    fun scanAll(
        context: Context,
        isCancelled: () -> Boolean = { false },
        onProgress: (Int, String) -> Unit
    ): List<AndroidCandidate> {
        val out = mutableListOf<AndroidCandidate>()
        val seenKeys = HashSet<String>()

        fun addUnique(items: List<AndroidCandidate>) {
            for (item in items) {
                val key = item.filePath ?: item.contentUri?.toString() ?: item.id
                if (seenKeys.add(key)) {
                    out += item
                }
            }
        }

        if (isCancelled()) return out
        onProgress(15, "Đang quét MediaStore (bao gồm thùng rác .trashed & pending)...")
        addUnique(scanMediaStore(context, isCancelled))

        if (isCancelled()) return out
        onProgress(45, "Đang quét thư mục LOST.DIR và .trashed...")
        val extRoot = Environment.getExternalStorageDirectory()
        addUnique(scanDirectoryMagic(File(extRoot, "LOST.DIR"), "LOST.DIR", "medium", isCancelled))

        if (isCancelled()) return out
        onProgress(65, "Đang kiểm tra tệp .trashed trong DCIM / Pictures / Download...")
        addUnique(scanTrashedFolders(extRoot, isCancelled))

        if (isCancelled()) return out
        onProgress(82, "Đang quét bộ nhớ đệm ứng dụng có thể đọc...")
        val androidData = File(extRoot, "Android/data")
        if (androidData.exists() && androidData.canRead()) {
            androidData.listFiles()?.forEach { pkgDir ->
                if (isCancelled()) return out
                val cache = File(pkgDir, "cache")
                if (cache.exists() && cache.canRead()) {
                    addUnique(scanDirectoryMagic(cache, "AppCache:${pkgDir.name}", "low", isCancelled))
                }
            }
        }

        if (!isCancelled()) {
            onProgress(100, "Hoàn tất quét (${out.size} tệp đã xác thực)")
        }
        return out
    }

    private fun scanMediaStore(
        context: Context,
        isCancelled: () -> Boolean
    ): List<AndroidCandidate> {
        val list = mutableListOf<AndroidCandidate>()
        val seenIds = HashSet<Long>()
        val collections = listOf(
            MediaStore.Images.Media.EXTERNAL_CONTENT_URI,
            MediaStore.Video.Media.EXTERNAL_CONTENT_URI,
            MediaStore.Files.getContentUri("external")
        )
        val projection = mutableListOf(
            MediaStore.MediaColumns._ID,
            MediaStore.MediaColumns.DISPLAY_NAME,
            MediaStore.MediaColumns.SIZE,
            MediaStore.MediaColumns.MIME_TYPE
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            projection += MediaStore.MediaColumns.IS_PENDING
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            projection += MediaStore.MediaColumns.IS_TRASHED
        }

        for (collectionUri in collections) {
            if (isCancelled()) break
            val cursor = try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    val queryArgs = Bundle().apply {
                        putInt(MediaStore.QUERY_ARG_MATCH_TRASHED, MediaStore.MATCH_INCLUDE)
                        putInt(MediaStore.QUERY_ARG_MATCH_PENDING, MediaStore.MATCH_INCLUDE)
                    }
                    context.contentResolver.query(
                        collectionUri,
                        projection.toTypedArray(),
                        queryArgs,
                        null
                    )
                } else {
                    context.contentResolver.query(
                        collectionUri,
                        projection.toTypedArray(),
                        null,
                        null,
                        null
                    )
                }
            } catch (_: SecurityException) {
                null
            } catch (_: Exception) {
                null
            } ?: continue

            cursor.use { c ->
                val idIdx = c.getColumnIndex(MediaStore.MediaColumns._ID)
                val nameIdx = c.getColumnIndex(MediaStore.MediaColumns.DISPLAY_NAME)
                val sizeIdx = c.getColumnIndex(MediaStore.MediaColumns.SIZE)
                if (idIdx < 0 || nameIdx < 0 || sizeIdx < 0) return@use
                val trashedIdx = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    c.getColumnIndex(MediaStore.MediaColumns.IS_TRASHED)
                } else -1
                val pendingIdx = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    c.getColumnIndex(MediaStore.MediaColumns.IS_PENDING)
                } else -1

                while (c.moveToNext()) {
                    if (isCancelled()) break
                    val id = c.getLong(idIdx)
                    if (!seenIds.add(id)) continue
                    val name = c.getString(nameIdx) ?: "media_$id"
                    val size = c.getLong(sizeIdx)
                    val isTrashed = trashedIdx >= 0 && c.getInt(trashedIdx) == 1
                    val isPending = pendingIdx >= 0 && c.getInt(pendingIdx) == 1
                    if (!isTrashed && !isPending && !name.startsWith(".trashed")) continue

                    val itemUri = ContentUris.withAppendedId(collectionUri, id)
                    val ext = sniffUriMagic(context, itemUri) ?: continue
                    val originLabel = when {
                        isTrashed -> "MediaStore.IS_TRASHED"
                        isPending -> "MediaStore.IS_PENDING"
                        else -> ".trashed"
                    }
                    list += AndroidCandidate(
                        id = "ms_$id",
                        title = name,
                        origin = originLabel,
                        detectedExt = ext,
                        sizeBytes = size,
                        confidence = "high",
                        sha256Prefix = "uri:$id",
                        contentUri = itemUri
                    )
                }
            }
        }
        return list
    }

    private fun scanTrashedFolders(
        root: File,
        isCancelled: () -> Boolean
    ): List<AndroidCandidate> {
        val out = mutableListOf<AndroidCandidate>()
        val dirs = listOf(File(root, "DCIM"), File(root, "Pictures"), File(root, "Download"))
        for (dir in dirs) {
            if (isCancelled()) break
            if (!dir.exists() || !dir.canRead()) continue
            for (f in dir.walkTopDown().maxDepth(3)) {
                if (isCancelled()) break
                if (f.isFile && f.name.startsWith(".trashed")) {
                    val ext = sniffFileMagic(f) ?: continue
                    val hash = quickSha256Prefix(f)
                    out += AndroidCandidate(
                        id = "file_${f.absolutePath.hashCode()}_$hash",
                        title = f.name,
                        origin = ".trashed",
                        detectedExt = ext,
                        sizeBytes = f.length(),
                        confidence = "high",
                        sha256Prefix = hash,
                        filePath = f.absolutePath
                    )
                }
            }
        }
        return out
    }

    private fun scanDirectoryMagic(
        dir: File,
        origin: String,
        conf: String,
        isCancelled: () -> Boolean
    ): List<AndroidCandidate> {
        if (!dir.exists() || !dir.canRead()) return emptyList()
        val out = mutableListOf<AndroidCandidate>()
        for (f in dir.walkTopDown().maxDepth(3)) {
            if (isCancelled()) break
            if (f.isFile && f.length() >= 64) {
                val ext = sniffFileMagic(f) ?: continue
                val hash = quickSha256Prefix(f)
                out += AndroidCandidate(
                    id = "f_${f.absolutePath.hashCode()}_$hash",
                    title = f.name,
                    origin = origin,
                    detectedExt = ext,
                    sizeBytes = f.length(),
                    confidence = conf,
                    sha256Prefix = hash,
                    filePath = f.absolutePath
                )
            }
        }
        return out
    }

    private fun sniffUriMagic(context: Context, uri: Uri): String? = try {
        context.contentResolver.openInputStream(uri)?.use { ins ->
            val buf = ByteArray(16)
            val n = ins.read(buf)
            if (n >= 8) classifyMagic(buf.copyOf(n)) else null
        }
    } catch (_: Exception) {
        null
    }

    private fun sniffFileMagic(file: File): String? = try {
        RandomAccessFile(file, "r").use { raf ->
            val buf = ByteArray(16)
            val n = raf.read(buf)
            if (n >= 8) classifyMagic(buf.copyOf(n)) else null
        }
    } catch (_: Exception) {
        null
    }

    internal fun classifyMagic(h: ByteArray): String? {
        if (h.size >= 3 && h[0] == 0xFF.toByte() && h[1] == 0xD8.toByte() && h[2] == 0xFF.toByte()) return "jpg"
        if (h.size >= 8 && h[0] == 0x89.toByte() && h[1] == 0x50.toByte() && h[2] == 0x4E.toByte() && h[3] == 0x47.toByte()) return "png"
        if (h.size >= 6 && String(h, 0, 6) in listOf("GIF87a", "GIF89a")) return "gif"
        if (h.size >= 12 && String(h, 4, 4) == "ftyp") return "mp4"
        if (h.size >= 5 && String(h, 0, 5) == "%PDF-") return "pdf"
        if (h.size >= 4 && h[0] == 0x50.toByte() && h[1] == 0x4B.toByte() && h[2] == 0x03.toByte() && h[3] == 0x04.toByte()) return "zip"
        return null
    }

    private fun quickSha256Prefix(file: File): String = try {
        val md = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { ins ->
            val buf = ByteArray(8192)
            val n = ins.read(buf)
            if (n > 0) md.update(buf, 0, n)
        }
        md.digest().take(6).joinToString("") { "%02x".format(it) }
    } catch (_: Exception) {
        "000000"
    }
}
