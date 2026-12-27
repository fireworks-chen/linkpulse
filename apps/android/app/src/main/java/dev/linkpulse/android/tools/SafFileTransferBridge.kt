package dev.linkpulse.android.tools

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.result.contract.ActivityResultContracts
import dev.linkpulse.android.ffi.LinkPulseNative
import dev.linkpulse.android.model.ConflictPolicy
import dev.linkpulse.android.model.TransferDirection
import dev.linkpulse.android.model.TransferItem
import dev.linkpulse.android.model.TransferRequest
import dev.linkpulse.android.model.TransferSourceKind
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import java.util.UUID

/**
 * Staged local file descriptor copied securely from an Android SAF `content://` URI into
 * app-private cache storage prior to handing the filesystem path to `linkpulse-ffi`.
 */
data class StagedSafFile(
    val transferId: String,
    val sanitizedFileName: String,
    val stagedFile: File,
    val sizeBytes: Long,
    val sha256Hex: String
)

/**
 * Android Storage Access Framework (SAF) file transfer bridge.
 *
 * Zero legacy storage permissions required:
 * 1. UI launches [createDocumentPickerContract] (`ActivityResultContracts.OpenDocument`).
 * 2. [stageAndEnqueueUpload] streams the selected `content://` [Uri] into an isolated private
 *    cache directory (`cacheDir/linkpulse_saf_staging/<uuid>/<sanitizedName>`) with strict
 *    filename sanitization, size bounds, and streaming SHA-256 computation.
 * 3. Calls [LinkPulseNative.enqueueTransfer] (`lp_ffi_file_transfer_enqueue_json`).
 * 4. [cleanupStagedTransfer] deletes staged cache files once the transfer finishes or cancels.
 */
class SafFileTransferBridge(
    context: Context,
    private val nativeClient: LinkPulseNative
) {
    private val appContext = context.applicationContext
    private val stagingRoot: File
        get() = File(appContext.cacheDir, STAGING_DIR_NAME).apply { mkdirs() }

    suspend fun stageAndEnqueueUpload(
        uri: Uri,
        remoteDir: String = "Downloads",
        conflictPolicy: ConflictPolicy = ConflictPolicy.RENAME
    ): Result<TransferItem> = withContext(Dispatchers.IO) {
        val staged = stageContentUri(uri).getOrElse { err ->
            return@withContext Result.failure(err)
        }
        try {
            val request = TransferRequest(
                transferId = staged.transferId,
                direction = TransferDirection.UPLOAD,
                sourceKind = TransferSourceKind.FILE_MANAGER,
                localPath = staged.stagedFile.absolutePath,
                remoteDir = sanitizeRemoteDir(remoteDir),
                conflictPolicy = conflictPolicy
            )
            val item = nativeClient.enqueueTransfer(request)
            Result.success(item)
        } catch (t: Throwable) {
            cleanupStagedTransfer(staged.transferId)
            Result.failure(t)
        }
    }

    internal fun stageContentUri(uri: Uri): Result<StagedSafFile> = runCatching {
        val transferId = UUID.randomUUID().toString()
        val displayName = queryDisplayName(uri) ?: "upload_$transferId.bin"
        val sanitizedName = sanitizeFileName(displayName)

        val transferDir = File(stagingRoot, transferId).apply { mkdirs() }
        val targetFile = File(transferDir, sanitizedName)

        // Canonical containment check against any residual path traversal
        val canonicalRoot = transferDir.canonicalFile
        val canonicalTarget = targetFile.canonicalFile
        require(canonicalTarget.path.startsWith(canonicalRoot.path + File.separator)) {
            "Unsafe staged file path rejected"
        }

        val resolver = appContext.contentResolver
        val digest = MessageDigest.getInstance("SHA-256")
        var totalBytes = 0L

        resolver.openInputStream(uri)?.use { input ->
            FileOutputStream(canonicalTarget).use { output ->
                val buffer = ByteArray(COPY_CHUNK_BYTES)
                while (true) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    totalBytes += read
                    if (totalBytes > MAX_STAGED_FILE_BYTES) {
                        throw IllegalArgumentException(
                            "所选文件超过单文件缓存上限 (${MAX_STAGED_FILE_BYTES / (1024 * 1024)} MiB)"
                        )
                    }
                    digest.update(buffer, 0, read)
                    output.write(buffer, 0, read)
                }
                output.fd.sync()
            }
        } ?: throw IllegalStateException("无法通过 Android SAF 打开所选文件流")

        val shaHex = digest.digest().joinToString("") { "%02x".format(it) }
        StagedSafFile(
            transferId = transferId,
            sanitizedFileName = sanitizedName,
            stagedFile = canonicalTarget,
            sizeBytes = totalBytes,
            sha256Hex = shaHex
        )
    }

    fun cleanupStagedTransfer(transferId: String) {
        if (transferId.isBlank() || transferId.contains('/') || transferId.contains('\\') || transferId.contains("..")) {
            return
        }
        runCatching {
            File(stagingRoot, transferId).deleteRecursively()
        }
    }

    fun cleanupAllStagedTransfers() {
        runCatching {
            stagingRoot.listFiles()?.forEach { it.deleteRecursively() }
        }
    }

    private fun queryDisplayName(uri: Uri): String? {
        return runCatching {
            appContext.contentResolver.query(
                uri,
                arrayOf(OpenableColumns.DISPLAY_NAME),
                null,
                null,
                null
            )?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0) cursor.getString(idx) else null
                } else {
                    null
                }
            }
        }.getOrNull()
    }

    companion object {
        private const val STAGING_DIR_NAME = "linkpulse_saf_staging"
        private const val COPY_CHUNK_BYTES = 64 * 1024
        const val MAX_STAGED_FILE_BYTES: Long = 2L * 1024L * 1024L * 1024L // 2 GiB safety ceiling

        fun createDocumentPickerContract(): ActivityResultContracts.OpenDocument =
            ActivityResultContracts.OpenDocument()

        /**
         * Strips path separators, traversal markers (`..`), and control characters from SAF display names.
         */
        fun sanitizeFileName(raw: String): String {
            val base = raw.substringAfterLast('/').substringAfterLast('\\')
            val cleaned = base
                .replace("..", "_")
                .filter { ch -> ch.code >= 0x20 && ch != '/' && ch != '\\' && ch != '\u0000' }
                .trim()
                .take(180)
            return cleaned.ifEmpty { "file.bin" }
        }

        fun sanitizeRemoteDir(raw: String): String {
            val cleaned = raw.trim().replace('\\', '/')
            if (cleaned.isEmpty() || cleaned.contains("..")) return "Downloads"
            return cleaned.trimStart('/').ifEmpty { "Downloads" }
        }
    }
}
