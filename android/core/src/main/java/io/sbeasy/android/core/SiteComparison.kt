package io.sbeasy.android.core

import java.lang.ref.WeakReference
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okio.ByteString.Companion.encodeUtf8

/** One comparison sheet owns these results. Keep the target out of logs and saved state. */
class SiteComparison internal constructor(
    val group: String,
    val results: List<NodeHealthResult>,
    private val targetDigest: String,
    private val network: HealthNetwork,
    private val generation: Long,
    private val routing: LocalRoutingSnapshot,
    runtime: RuntimeControl,
) {
    private val owner = WeakReference(runtime)
    internal fun matches(snapshot: LocalRoutingSnapshot): Boolean {
        val control = owner.get() ?: return false
        return RuntimeBridge.control === control && generation == control.configurationGeneration &&
            network == control.healthNetwork && routing === snapshot && VpnRuntimeState.state.value.phase == VpnPhase.CONNECTED
    }

    internal fun previous(snapshot: LocalRoutingSnapshot, tag: String, digest: String) =
        results.takeIf { matches(snapshot) && group == tag && targetDigest == digest }
}

private val publicHost = Regex("""(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}""")

internal fun siteUrl(input: String): String {
    val raw = input.trim()
    require(raw.isNotEmpty() && raw.length <= 2048 && raw.none { it.isISOControl() || it == '\\' }) { "请输入有效的 HTTPS 网址" }
    val url = (if ("://" in raw) raw else "https://$raw").toHttpUrlOrNull()
    require(url?.isHttps == true && url.username.isEmpty() && url.password.isEmpty()) { "只支持不含用户名和密码的 HTTPS 网址" }
    require(url.port == 443 && url.host.length <= 253 && publicHost.matches(url.host) &&
        listOf(".local", ".localhost", ".internal", ".lan", ".home.arpa").none { url.host.endsWith(it) }) {
        "请输入公开的 HTTPS 域名，仅支持默认端口 443"
    }
    return url.newBuilder().query(null).fragment(null).build().toString().also(HealthPolicy::validateProbeUrl)
}

fun LocalRoutingSnapshot.siteCandidates(tag: String, group: ProxyGroupSnapshot?): List<String> {
    if (group == null || group.tag != tag || tag !in selections || tag in blockedGroups) return emptyList()
    val members = group.items.map { it.tag }.toSet()
    val pool = automaticGroups[tag]
    return availableNodes.filter {
        it.type !in setOf("automatic", "direct", "wireguard", "tailscale", "selector", "urltest", "block", "dns") && it.tag in members && (pool == null || it.tag in pool)
    }.map { it.tag }.distinct()
}

suspend fun AgentRepository.compareSite(
    tag: String, address: String, candidates: List<String>, previous: SiteComparison? = null,
): SiteComparison {
    val url = siteUrl(address)
    val digest = url.encodeUtf8().sha256().hex()
    val runtime = requireNotNull(RuntimeBridge.control) { "请先连接 VPN" }
    val network = requireNotNull(runtime.healthNetwork) { "正在切换网络，请稍后重试" }
    val generation = runtime.configurationGeneration
    val snapshot = routing.value
    val targets = candidates.distinct()
    val allowed = snapshot.siteCandidates(tag, RuntimeObservability.groups.value.find { it.tag == tag }).toSet()
    require(targets.size in 1..32 && targets.all { it in allowed }) { "请选择本组内的 1–32 个可用代理节点" }
    fun checkCurrent() = check(RuntimeBridge.control === runtime && runtime.healthNetwork == network &&
        runtime.configurationGeneration == generation && routing.value === snapshot &&
        VpnRuntimeState.state.value.phase == VpnPhase.CONNECTED) { "网络或配置已变化，请重新测试" }

    // Never select an outbound, edit the policy, report to the center or feed
    // the scheduled health check. /sb-site never updates URLTest history.
    val measured = runtime.measureGroups(snapshot, mapOf(tag to targets), siteUrl = url, beforeProbe = ::checkCurrent)
    checkCurrent()
    val rows = measured.getValue(tag).scored(previous?.previous(snapshot, tag, digest))
        .sortedWith(compareByDescending<NodeHealthResult> { it.healthy }.thenByDescending { it.quality?.score }
            .thenBy { it.latencyMillis }.thenBy { it.tag })
    return SiteComparison(tag, rows, digest, network, generation, snapshot, runtime)
}
