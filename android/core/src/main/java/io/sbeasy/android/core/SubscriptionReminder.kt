package io.sbeasy.android.core

import java.security.MessageDigest

/** No subscription names, URLs or traffic figures are needed outside the private UI. */
data class SubscriptionReminder(val expiring: Int, val lowQuota: Int, val fingerprint: String) {
    fun shouldSend(nowMillis: Long, previous: String?, sentAtMillis: Long): Boolean =
        previous != fingerprint && (sentAtMillis == 0L || nowMillis - sentAtMillis >= 86_400_000L)

    companion object {
        fun collect(records: List<LocalSubscription>, nowMillis: Long): SubscriptionReminder? {
            val now = nowMillis / 1000
            var expiring = 0
            var low = 0
            val entries = records.sortedBy { it.id }.mapNotNull { record ->
                if (!record.remote || record.lastSuccess <= 0 || record.error != null) return@mapNotNull null
                val quota = record.quota
                val deadline = quota.expire?.takeIf { it in 1..(now + 3 * 86_400) }
                val capacity = quota.total ?: 0
                val depleted = capacity > 0 && quota.upload != null && quota.download != null &&
                    quota.upload >= 0 && quota.download >= 0 && (quota.remaining ?: Long.MAX_VALUE) <= capacity / 10
                if (deadline == null && !depleted) return@mapNotNull null
                if (deadline != null) expiring++
                if (depleted) low++
                "${record.id}:$deadline:$depleted"
            }
            if (entries.isEmpty()) return null
            val fingerprint = MessageDigest.getInstance("SHA-256").digest(entries.joinToString("\n").toByteArray())
                .joinToString("") { "%02x".format(it) }
            return SubscriptionReminder(expiring, low, fingerprint)
        }
    }
}
