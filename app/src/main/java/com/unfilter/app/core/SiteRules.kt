package com.unfilter.app.core

/**
 * The user's per-site choices: a site (and all its subdomains) always uses one method, or no tricks at
 * all. A pinned site skips auto mode. Like ByeDPI's host lists, but one rule per site and no syntax.
 *
 * Stored as lines "site<TAB>value", value = [DIRECT], a preset id, or "s:" + an encoded strategy (used
 * when pinning something auto mode learned that isn't a preset).
 */
data class SiteRule(val site: String, val value: String) {
    companion object {
        const val DIRECT = "direct"
    }
}

class SiteRules(rules: List<SiteRule>, private val resolve: (String) -> Strategy?) {
    private val map: Map<String, Strategy> = rules.mapNotNull { r -> resolve(r.value)?.let { normalize(r.site) to it } }.toMap()

    val isEmpty get() = map.isEmpty()

    /** The pinned strategy for [host]: the rule for the host itself, else for its closest parent domain. */
    fun match(host: String?): Strategy? {
        if (host == null || map.isEmpty()) return null
        var h = normalize(host)
        while (true) {
            map[h]?.let { return it }
            val dot = h.indexOf('.')
            if (dot < 0) return null
            h = h.substring(dot + 1)
        }
    }

    companion object {
        val NONE = SiteRules(emptyList()) { null }

        fun normalize(site: String) = site.trim().lowercase().removePrefix("https://").removePrefix("http://")
            .substringBefore('/').substringBefore(':').trimEnd('.').removePrefix("*.")

        fun parse(lines: List<String>): List<SiteRule> = lines.mapNotNull { l ->
            val site = normalize(l.substringBefore('\t'))
            val value = l.substringAfter('\t', "")
            if (site.isEmpty() || value.isEmpty()) null else SiteRule(site, value)
        }

        fun format(rules: List<SiteRule>): List<String> = rules.map { "${it.site}\t${it.value}" }

        /** Value for pinning [s]: the preset id if it is one, else the encoded strategy. */
        fun valueFor(s: Strategy): String = when {
            s.isPassThrough -> SiteRule.DIRECT
            else -> Presets.all.firstOrNull { it.strategy == s }?.id ?: "s:" + s.encode()
        }

        /** Default resolver: direct / preset id / encoded strategy ("custom" is resolved by the caller). */
        fun resolveBasic(value: String): Strategy? = when {
            value == SiteRule.DIRECT -> Strategy()
            value.startsWith("s:") -> runCatching { Strategy.decode(value.removePrefix("s:")) }.getOrNull()
            else -> Presets.byId(value)?.strategy
        }
    }
}
