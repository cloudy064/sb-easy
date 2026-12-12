package io.sbeasy.android.core

import org.junit.Assert.*
import org.junit.Test

class SubscriptionReminderTest {
    private val now = 1_900_000_000_000L
    private val source = LocalSubscription("id", "Private name", "https://private.example", true, lastSuccess = now)
    private fun collect(quota: SubscriptionQuota) = SubscriptionReminder.collect(listOf(source.copy(quota = quota)), now)

    @Test fun unknownUsageAndInvalidOrFailedSourcesNeverProduceAQuotaAlarm() {
        assertNull(collect(SubscriptionQuota()))
        assertNull(collect(SubscriptionQuota(total = 100, download = 99)))
        assertNull(collect(SubscriptionQuota(total = 0, upload = 0, download = 0)))
        assertNull(collect(SubscriptionQuota(total = 100, upload = 10, download = 79)))
        val warning = source.copy(quota = SubscriptionQuota(total = 100, upload = 11, download = 80))
        assertNull(SubscriptionReminder.collect(listOf(warning.copy(remote = false), warning.copy(error = "failed"),
            warning.copy(lastSuccess = 0)), now))
    }

    @Test fun expiryAndTrafficWarningsAreCombinedAndRateLimited() {
        val deadline = now / 1000 + 3 * 86400
        assertNull(collect(SubscriptionQuota(expire = deadline + 1)))
        val due = requireNotNull(collect(SubscriptionQuota(expire = deadline)))
        assertEquals(1, due.expiring)
        assertEquals(0, due.lowQuota)
        val both = requireNotNull(collect(SubscriptionQuota(total = 100, upload = 20, download = 70, expire = deadline)))
        assertEquals(1, both.expiring)
        assertEquals(1, both.lowQuota)
        assertTrue(due.shouldSend(now, null, 0))
        assertFalse(due.shouldSend(now + 86_400_000, due.fingerprint, now))
        assertFalse(both.shouldSend(now + 86_399_999, due.fingerprint, now))
        assertTrue(both.shouldSend(now + 86_400_000, due.fingerprint, now))
        assertEquals(both.fingerprint, collect(SubscriptionQuota(total = 100, upload = 20, download = 71, expire = deadline))!!.fingerprint)
        assertFalse(both.fingerprint.contains("private"))
    }
}
