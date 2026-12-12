package io.sbeasy.android.core

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit

/** A node can reach one service while failing another. Share only identical probes. */
private data class Target(val tag: String, val url: String)

internal suspend fun RuntimeControl.measureGroups(
    routing: LocalRoutingSnapshot,
    targets: Map<String, List<String>>,
    retryActive: Map<String, String> = emptyMap(),
): Map<String, List<NodeHealthResult>> {
    val timeout = routing.policy?.health?.timeoutMillis ?: HealthPolicy().timeoutMillis
    val plan = targets.mapValues { (group, tags) ->
        val url = routing.probeUrl(group)
        tags.distinct().map { Target(it, url) }
    }
    val retry = retryActive.map { (group, tag) -> Target(tag, routing.probeUrl(group)) }.toSet()
    val slots = Semaphore(8)
    suspend fun request(target: Target): NodeHealthResult = slots.withPermit {
        try {
            val result = probeOutbound(target.tag, target.url, timeout)
            if (result.healthy && result.latencyMillis!! > timeout) NodeHealthResult(target.tag, null, "探测超时") else result
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            NodeHealthResult(target.tag, null, "节点探测失败")
        }
    }
    val measured = coroutineScope {
        plan.values.flatten().distinct().map { target -> async {
            val first = request(target)
            target to if (!first.healthy && target in retry) {
                delay(400)
                request(target)
            } else first
        } }.awaitAll().toMap()
    }
    return plan.mapValues { (_, group) -> group.map(measured::getValue) }
}
