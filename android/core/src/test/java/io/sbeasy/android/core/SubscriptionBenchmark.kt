package io.sbeasy.android.core

import org.junit.Test

class SubscriptionBenchmark {
    @Test fun subscriptionImport() {
        for (copies in listOf(false, true)) {
            val body = (1..512).joinToString(",", "[", "]") {
                val name = if (copies) "region" else "region-$it"
                """{"type":"trojan","tag":"$name","server":"node-$it.example","server_port":443,"password":"fixture","tls":{"enabled":true,"server_name":"example.com"}}"""
            }
            fun parse() {
                val result = SubscriptionParser.parse(body)
                check(result.nodes.size == 512 && result.issues.isEmpty())
                check(result.nodes.last().getString("tag") == if (copies) "region (512)" else "region-512")
            }
            repeat(50) { parse() }
            val samples = List(31) { kotlin.system.measureNanoTime { repeat(3) { parse() } } / 3 }.sorted()
            println("JSON import nodes=512 duplicates=$copies p50=${samples[15] / 1e6} ms p90=${samples[27] / 1e6} ms")
        }
    }
}
