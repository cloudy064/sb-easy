package io.sbeasy.android.core

/** These samples are advisory. Never change the pool or pin a node based on a score. */
class NodeQuality internal constructor(private val delays: List<Int>) {
    val samples: Int get() = delays.size
    val successes: Int = delays.count { it > 0 }
    val score: Int = run {
        val passed = delays.filter { it > 0 }
        if (passed.isEmpty()) 0 else {
            val speed = (2000 * successes - passed.sum()).coerceAtLeast(0)
            val stability = (1000 - passed.max() + passed.min()).coerceAtLeast(0)
            val points = 120000 * successes + 25 * speed + 30 * successes * stability
            (points + 1000 * samples) / (2000 * samples)
        }
    }

    internal fun next(result: NodeHealthResult) = NodeQuality(
        (delays + (result.latencyMillis?.takeIf { result.healthy } ?: 0)).takeLast(10),
    )
}

internal fun List<NodeHealthResult>.scored(previous: List<NodeHealthResult>?): List<NodeHealthResult> {
    val prior = previous.orEmpty().associateBy { it.tag }
    return map { result ->
        val history = prior[result.tag]?.quality ?: NodeQuality(emptyList())
        result.copy(quality = history.next(result))
    }
}

enum class SwitchReason { UNREACHABLE, FASTER, NETWORK_PREFERENCE }
enum class SwitchOutcome { VERIFIED, SWITCH_FAILED, RESTORED, RESTORE_FAILED }

data class AutoSwitch(
    val timestamp: Long,
    val group: String,
    val transport: AccessTransport,
    val from: String,
    val to: String,
    val reason: SwitchReason,
    val outcome: SwitchOutcome,
)

internal fun HealthSnapshot.withMeasurements(
    measured: Map<String, List<NodeHealthResult>>,
    network: HealthNetwork,
    generation: Long,
    replace: Boolean = false,
    events: List<AutoSwitch> = emptyList(),
): HealthSnapshot {
    // A group has one configured URL. Policy edits clear the snapshot. A handover
    // starts a new score window but must leave the reason for the switch visible.
    val prior = if (sampleNetwork == network && sampleGeneration == generation) byGroup else emptyMap()
    val scored = measured.mapValues { (tag, results) -> results.scored(prior[tag]) }
    return copy(
        checking = false,
        byGroup = if (replace) scored else prior + scored,
        sampleNetwork = network,
        sampleGeneration = generation,
        switches = (events.sortedByDescending { it.timestamp } + switches).take(20),
    )
}
