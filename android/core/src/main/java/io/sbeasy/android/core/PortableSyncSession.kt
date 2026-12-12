package io.sbeasy.android.core

import java.io.Closeable
import java.io.IOException
import java.nio.CharBuffer
import java.nio.charset.CharacterCodingException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import okio.ByteString
import okio.ByteString.Companion.encodeUtf8
import org.json.JSONObject

/** One explicitly authorized direction on the foreground preferences page. Takes ownership of password. */
class PortableSyncSession(
    private val client: PreferencesSyncClient,
    private val repository: AgentRepository,
    private val direction: Direction,
    private val password: CharArray,
    private val includeRoutes: Boolean = false,
    private val autoAdd: Boolean = false,
) : Closeable {
    companion object {
        const val SLOT = "portable-personal-v1"
        const val PASSWORD_RULE = "同步口令须为 12–1024 个 UTF-8 字节，不能包含空字符（NUL）"
        private const val CONFLICT = "云端版本已变化，请重新开启并核对内容"

        // Both peers must accept exactly these bytes. Do not trim or normalize.
        fun validPassword(input: CharSequence): Boolean {
            if (input.length > 1024 || '\u0000' in input) return false
            val encoded = try { Charsets.UTF_8.newEncoder().encode(CharBuffer.wrap(input)) }
                catch (_: CharacterCodingException) { return false }
            return try { encoded.remaining() in 12..1024 }
                finally { if (encoded.hasArray()) encoded.array().fill(0) }
        }
    }

    init {
        if (!validPassword(CharBuffer.wrap(password))) {
            password.fill('\u0000')
            throw IllegalArgumentException(PASSWORD_RULE)
        }
    }

    enum class Direction { SEND, RECEIVE }
    data class Status(val message: String, val needsConfirmation: Boolean = false, val imported: Boolean = false)

    private data class Review(
        val remote: RemotePreferences,
        val digest: ByteString? = null,
        val preview: PreferencesPreview? = null,
    )

    private val lock = Mutex()
    @Volatile private var closed = false
    @Volatile private var pending: Review? = null
    private var previous: RemotePreferences? = null
    private var sentDigest: ByteString? = null
    private var receivedOnce = false

    override fun close() {
        pending = null
        if (closed) return
        closed = true
        password.fill('\u0000')
        client.cancelRequests()
    }

    private suspend fun ensureRunning() {
        currentCoroutineContext().ensureActive()
        check(!closed) { "跨端同步已停止" }
        check(repository.state.value.mode == ClientMode.STANDALONE) { "请先切换到独立模式" }
    }

    /** Only a failed read can be retried. A failed write may already have committed. */
    suspend fun checkNow(confirm: Boolean = false): Status = withContext(Dispatchers.IO) {
        lock.withLock {
            try {
                ensureRunning()
                val review = pending
                check(confirm == (review != null)) { "请先核对本次预览" }
                val remote = try {
                    client.get(SLOT)
                } catch (error: IOException) {
                    if (confirm) throw error
                    return@withLock Status("暂时无法读取中心，30 秒后再试")
                }
                ensureRunning()
                val last = previous
                check(review == null || review.remote == remote) { CONFLICT }
                check(last == null || remote == last || remote.revision > last.revision) { CONFLICT }
                val status = when (direction) {
                    Direction.SEND -> send(remote, review)
                    Direction.RECEIVE -> receive(remote, review)
                }
                ensureRunning()
                if (!status.needsConfirmation) pending = null
                status
            } catch (error: Exception) {
                close()
                throw error
            }
        }
    }

    private suspend fun send(remote: RemotePreferences, review: Review?): Status {
        check(previous == null || previous == remote) { CONFLICT }
        val local = repository.exportCrossPlatformPreferences(includeRoutes)
        val digest = local.encodeUtf8().sha256()
        val revision = remote.revision
        if (digest == sentDigest) return Status("云端版本 $revision，本机内容未变")
        val source = CrossPlatformPreferences.decode(local)
        if (review != null) {
            check(review.digest == digest) { "预览后本机内容已变化，请重新核对" }
        } else if (previous == null && revision > 0) {
            val action = if (remote.deleted) {
                "版本 $revision 已删除。是否用本机内容恢复此槽位？"
            } else {
                val stored = PreferencesEnvelope.decrypt(requireNotNull(remote.envelope), password)
                val original = CrossPlatformPreferences.decode(stored)
                if (ConfigMergePatch.equal(JSONObject(stored), JSONObject(local))) {
                    previous = remote
                    sentDigest = digest
                    return Status("云端版本 $revision，内容一致，无需上传")
                }
                "云端版本 $revision 包含${summary(original)}。替换后只保留这次发送的内容。"
            }
            pending = Review(remote, digest = digest)
            return Status("$action\n本机将发送${summary(source)}。请先确认其他设备无需保留旧内容。", needsConfirmation = true)
        }
        val encrypted = PreferencesEnvelope.encrypt(local, password)
        ensureRunning()
        check(repository.exportCrossPlatformPreferences(includeRoutes) == local) {
            "加密期间本机内容已变化，请重新核对"
        }
        ensureRunning()
        val saved = client.put(SLOT, revision, encrypted)
        check(saved.revision == revision + 1 && saved.envelope != null &&
            ConfigMergePatch.equal(JSONObject(encrypted), JSONObject(saved.envelope))) { "中心写入结果不确定，请重新读取" }
        previous = saved
        sentDigest = digest
        return Status("已加密发送，云端版本 ${saved.revision}")
    }

    private fun summary(value: PortablePreferences): String =
        "${value.subscriptions.size} 个订阅、${value.subscriptions.sumOf { it.nodes.size }} 个节点和${value.standaloneRouting?.groups?.size ?: 0} 个域名组"

    private suspend fun receive(remote: RemotePreferences, review: Review?): Status {
        val revision = remote.revision
        if (revision == 0L) return Status("云端暂无跨端内容，等待发送端上传")
        check(!remote.deleted) { "云端内容已删除，已保留本机内容" }
        if (remote == previous) return Status("已检查云端版本 $revision，暂无新版本")
        val candidate = review?.preview ?: repository.previewPortableSync(
            PreferencesEnvelope.decrypt(requireNotNull(remote.envelope), password)
        )
        if (candidate == null) {
            previous = remote
            return Status("云端版本 $revision 没有新增内容，已跳过相同记录")
        }
        if (review == null && !(autoAdd && receivedOnce && candidate.canAutoAdd)) {
            pending = Review(remote, preview = candidate)
            return Status("云端版本 $revision\n${candidate.description}", needsConfirmation = true)
        }
        ensureRunning()
        val context = currentCoroutineContext()
        repository.importPreferences(candidate) {
            context.ensureActive()
            check(!closed) { "跨端同步已停止" }
        }
        receivedOnce = true
        previous = remote
        return Status("已合并云端版本 $revision 的新增内容，已有记录保持不变", imported = true)
    }
}
