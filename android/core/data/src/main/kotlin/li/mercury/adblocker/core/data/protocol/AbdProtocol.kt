/*
 * Copyright (C) 2026 Mercury Li
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

package li.mercury.adblocker.core.data.protocol

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import li.mercury.adblocker.core.data.AbdException
import li.mercury.adblocker.core.data.AbdOverview
import li.mercury.adblocker.core.model.AppIdentity
import li.mercury.adblocker.core.model.AppSelections
import li.mercury.adblocker.core.model.AppUnavailableReason
import li.mercury.adblocker.core.model.BackupImportSummary
import li.mercury.adblocker.core.model.BlockedCount
import li.mercury.adblocker.core.model.DaemonStatus
import li.mercury.adblocker.core.model.DailyStats
import li.mercury.adblocker.core.model.DecisionStage
import li.mercury.adblocker.core.model.DnsBlockMode
import li.mercury.adblocker.core.model.DnsConfig
import li.mercury.adblocker.core.model.DnsMode
import li.mercury.adblocker.core.model.DnsObservation
import li.mercury.adblocker.core.model.DnsOutcome
import li.mercury.adblocker.core.model.DnsTransport
import li.mercury.adblocker.core.model.FilterLevel
import li.mercury.adblocker.core.model.FilterList
import li.mercury.adblocker.core.model.FilteredApp
import li.mercury.adblocker.core.model.FilteringCoverage
import li.mercury.adblocker.core.model.FilteringScope
import li.mercury.adblocker.core.model.LevelReason
import li.mercury.adblocker.core.model.ListUpdateState
import li.mercury.adblocker.core.model.LocalAction
import li.mercury.adblocker.core.model.PassReason
import li.mercury.adblocker.core.model.PinnedHost
import li.mercury.adblocker.core.model.RequestEvent
import li.mercury.adblocker.core.model.RuleCheckResult
import li.mercury.adblocker.core.model.RuleIssue
import li.mercury.adblocker.core.model.RuleIssueCode
import li.mercury.adblocker.core.model.RuleIssueKind
import li.mercury.adblocker.core.model.RuleIssueReason
import li.mercury.adblocker.core.model.RuleSource
import li.mercury.adblocker.core.model.RulesCheck
import li.mercury.adblocker.core.model.TemporaryChange
import li.mercury.adblocker.core.model.TemporaryEntry
import li.mercury.adblocker.core.model.TemporaryIssue
import li.mercury.adblocker.core.model.TemporaryMode
import li.mercury.adblocker.core.model.TemporaryState
import li.mercury.adblocker.core.model.UpdateEvent
import li.mercury.adblocker.core.model.Verdict
import li.mercury.adblocker.core.model.WatchEvent
import java.time.Instant

/*
 * What abd prints, read into the model. The formats are fixed by the files in
 * testdata/protocol, which the daemon's tests and AbdProtocolTest both read.
 * Unknown fields are ignored. A missing required field fails with
 * AbdException.BadOutput.
 */

private val json = Json {
    ignoreUnknownKeys = true
    // Values of enum-like fields the app does not know are mapped by hand.
    coerceInputValues = false
}

// The serializer's messages quote the text they could not read, which can
// name hosts and addresses: only the kind of error is kept.
private inline fun <T> reading(what: String, block: () -> T): T = try {
    block()
} catch (e: SerializationException) {
    throw AbdException.BadOutput("$what: ${e.javaClass.simpleName}")
} catch (e: IllegalArgumentException) {
    throw AbdException.BadOutput("$what: ${e.javaClass.simpleName}")
}

private fun Long?.toInstant(): Instant? = this?.let(Instant::ofEpochSecond)

@Serializable
private class StatusDto(
    val running: Boolean,
    val pid: Int? = null,
    val started: Long? = null,
    val version: String? = null,
    val apps: Int? = null,
    @SerialName("filtering_apps") val filteringApps: Int? = null,
    val rules: Int? = null,
    @SerialName("host_rules") val hostRules: Int? = null,
    val exclusions: Int? = null,
    val paused: Boolean = false,
    @SerialName("resume_at") val resumeAt: Long? = null,
    val ipv6: Boolean? = null,
    @SerialName("lists_updated") val listsUpdated: Long? = null,
    @SerialName("url_filtering") val urlFiltering: Boolean? = null,
    val scope: String = "chosen",
    // Current daemons report the setting, which defaults to on. Older daemons may omit it.
    val cosmetic: Boolean? = null,
    @SerialName("activity_buffer") val activityBuffer: Boolean = false,
    @SerialName("boot_guard") val bootGuard: Long? = null,
)

fun parseStatus(text: String): DaemonStatus = reading("status") { json.decodeFromString<StatusDto>(text).toStatus() }

private fun StatusDto.toStatus() = DaemonStatus(
    running = running,
    pid = pid,
    startedAt = started.toInstant(),
    version = version,
    apps = apps,
    rules = rules,
    hostRules = hostRules,
    exclusions = exclusions,
    paused = paused,
    resumeAt = resumeAt.toInstant(),
    ipv6 = ipv6,
    listsUpdated = listsUpdated.toInstant(),
    urlFiltering = urlFiltering,
    filteringScope = scope.toFilteringScope(),
    cosmetic = cosmetic,
    bootGuard = bootGuard.toInstant(),
    filteringApps = filteringApps,
    activityBuffer = activityBuffer,
)

@Serializable
private class AppSelectionsDto(val scope: String, val chosen: Set<String>, val excluded: Set<String>)

private fun String.toFilteringScope() = when (this) {
    "all" -> FilteringScope.All
    "user" -> FilteringScope.User
    else -> FilteringScope.Chosen
}

fun parseAppSelections(text: String): AppSelections = reading("app selections") {
    val selections = json.decodeFromString<AppSelectionsDto>(text)
    AppSelections(selections.scope.toFilteringScope(), selections.chosen, selections.excluded)
}

@Serializable
private class AppDto(
    @SerialName("package") val packageName: String,
    @SerialName("profile_serial") val profileSerial: Long? = null,
    @SerialName("paused_until") val pausedUntil: Long? = null,
    val effective: EffectiveDto,
    @SerialName("unavailable_reason") val unavailableReason: String? = null,
    @SerialName("https_enabled") val httpsEnabled: Boolean? = null,
    @SerialName("cosmetic_enabled") val cosmeticEnabled: Boolean? = null,
)

@Serializable
private class EffectiveDto(val http: LevelDto, val https: LevelDto)

@Serializable
private class LevelDto(val level: String, val reason: String? = null)

private fun String.toFilterLevel(): FilterLevel = if (this == "full") FilterLevel.Full else FilterLevel.Hosts

fun parseApps(text: String): List<FilteredApp> = reading("apps") {
    json.decodeFromString<List<AppDto>>(text).map {
        val http = it.effective.http
        val https = it.effective.https
        val unavailable = it.unavailableReason?.let(::unavailableReason)
            ?: AppUnavailableReason.Unavailable.takeIf { http.level == "off" || https.level == "off" }
        val level = https.level.toFilterLevel().takeIf { unavailable == null }
        val identity = AppIdentity(it.packageName, it.profileSerial)
        FilteredApp(
            packageName = identity.packageName,
            profileSerial = identity.profileSerial,
            pausedUntil = it.pausedUntil.toInstant(),
            httpLevel = http.level.toFilterLevel().takeIf { unavailable == null },
            level = level,
            unavailableReason = unavailable,
            httpsEnabled = it.httpsEnabled ?: true,
            cosmeticEnabled = it.cosmeticEnabled ?: true,
            levelReason = when {
                level == null || level == FilterLevel.Full -> null
                https.reason == "url_filtering_off" -> LevelReason.UrlFilteringOff
                https.reason == "app_https_off" -> LevelReason.AppHttpsOff
                https.reason == "ca_not_installed" -> LevelReason.CaNotInstalled
                https.reason == "exclusions_pending" -> LevelReason.ExclusionsPending
                https.reason == "profile_trust_unavailable" -> LevelReason.ProfileTrustUnavailable
                else -> LevelReason.Unknown
            },
        )
    }
}

private fun unavailableReason(value: String): AppUnavailableReason = when (value) {
    "shared_uid" -> AppUnavailableReason.SharedUid
    else -> AppUnavailableReason.Unavailable
}

@Serializable
private class AppEligibilityDto(val apps: Map<String, String>, val groups: List<SharedUidGroup> = emptyList())

data class AppEligibility(val apps: Map<String, AppUnavailableReason?>, val groups: List<SharedUidGroup> = emptyList())

@Serializable
data class SharedUidGroup(val id: String, val packages: Set<String>) {
    init {
        require(id.isNotEmpty() && ':' !in id && '@' !in id && packages.isNotEmpty())
    }

    val target: String get() = "@$id"
}

internal fun parseAppEligibility(text: String): AppEligibility = reading("app eligibility") {
    val dto = json.decodeFromString<AppEligibilityDto>(text)
    AppEligibility(dto.apps.mapValues { (_, value) -> if (value == "eligible") null else unavailableReason(value) }, dto.groups)
}

@Serializable
data class WorkProfile(
    val serial: Long,
    /** Null if this known profile could not be inventoried. */
    val packages: Set<String>?,
    val groups: List<SharedUidGroup>? = emptyList(),
)

@Serializable
private class ProfilesDto(val profiles: List<WorkProfile>)

internal fun parseWorkProfiles(text: String): List<WorkProfile> = reading("app profiles") {
    json.decodeFromString<ProfilesDto>(text).profiles.also { profiles ->
        require(profiles.all { it.serial > 0 } && profiles.distinctBy { it.serial }.size == profiles.size)
    }
}

/** How many days `abd stats --json` returns. */
internal const val STATS_DAYS = 7

@Serializable
private class StatsDto(
    val days: List<JsonArray>,
    val apps: Map<String, List<JsonArray>>,
    val coverage: Map<String, CoverageDto>? = null,
)

@Serializable
private class CoverageDto(
    @SerialName("requests_allowed") val allowed: JsonElement,
    val decrypted: JsonElement,
    @SerialName("tls_passthrough") val reasons: Map<String, JsonElement>,
    val partial: Boolean,
)

private fun CoverageDto.toCoverage(): FilteringCoverage {
    val counts = mutableMapOf<PassReason, Long>()
    for ((key, value) in reasons) {
        val reason = passReason(key)
        val n = value.nonnegativeCount()
        val prior = counts[reason] ?: 0L
        if (n > 0) counts[reason] = if (Long.MAX_VALUE - prior < n) Long.MAX_VALUE else prior + n
    }
    return FilteringCoverage(allowed.nonnegativeCount(), decrypted.nonnegativeCount(), counts, partial)
}

fun parseStats(text: String): DailyStats = reading("stats") { json.decodeFromString<StatsDto>(text).toDailyStats() }

private fun StatsDto.toDailyStats() = DailyStats(
    days = days.toBlockedDays(),
    apps = apps.mapValues { (_, days) -> days.toBlockedDays() },
    coverage = coverage?.also { require(it.keys == apps.keys) }?.mapValues { it.value.toCoverage() }.orEmpty(),
)

private fun List<JsonArray>.toBlockedDays(): List<BlockedCount> {
    require(size == STATS_DAYS)
    return map { pair ->
        require(pair.size == 2)
        BlockedCount(requests = pair[0].nonnegativeCount(), hosts = pair[1].nonnegativeCount())
    }
}

private fun JsonElement.nonnegativeCount(): Long {
    val value = jsonPrimitive
    val count = value.longOrNull
    require(!value.isString && count != null && count >= 0)
    return count
}

@Serializable
private class ListDto(
    val url: String,
    val enabled: Boolean,
    val title: String? = null,
    val rules: Int? = null,
    val updated: Long? = null,
    val error: String? = null,
    @SerialName("using_previous_address") val usingPreviousAddress: Boolean = false,
    val loaded: Boolean? = null,
)

fun parseLists(text: String): List<FilterList> = reading("lists") {
    json.decodeFromString<List<ListDto>>(text).map(ListDto::toFilterList)
}

private fun ListDto.toFilterList() = FilterList(url, enabled, title, rules, updated.toInstant(), error, usingPreviousAddress, loaded)

@Serializable
private class OverviewDto(val status: StatusDto, val stats: StatsDto, val lists: List<ListDto>)

internal fun parseOverview(text: String): AbdOverview = reading("overview") {
    val dto = json.decodeFromString<OverviewDto>(text)
    AbdOverview(dto.status.toStatus(), dto.stats.toDailyStats(), dto.lists.map(ListDto::toFilterList))
}

@Serializable
private class UpdateDto(
    val event: String,
    val lists: Int = 0,
    val url: String? = null,
    val state: String? = null,
    val rules: Int? = null,
    val error: String? = null,
    val updated: Int = 0,
    val unchanged: Int = 0,
    val failed: Int = 0,
    @SerialName("exclusions_ready") val exclusionsReady: JsonElement? = null,
    @SerialName("exclusions_failed") val exclusionsFailed: JsonElement? = null,
)

/** One line of `abd update --json`, or null for an event this app does not know. */
fun parseUpdateEvent(line: String): UpdateEvent? = reading("update") {
    val dto = json.decodeFromString<UpdateDto>(line)
    when (dto.event) {
        "start" -> UpdateEvent.Started(dto.lists)

        "done" -> {
            val ready = (dto.exclusionsReady as? JsonPrimitive)?.takeUnless { it.isString }
            val failed = (dto.exclusionsFailed as? JsonPrimitive)?.takeUnless { it.isString }
            UpdateEvent.Finished(
                dto.updated,
                dto.unchanged,
                dto.failed,
                ready?.content?.toBooleanStrictOrNull()
                    ?: throw AbdException.BadOutput("update: invalid exclusions readiness"),
                failed?.intOrNull?.takeIf { it >= 0 && it.toString() == failed.content }
                    ?: throw AbdException.BadOutput("update: invalid exclusions failures"),
            )
        }

        "list" -> {
            val state = when (dto.state) {
                "fetching" -> ListUpdateState.Fetching
                "updated" -> ListUpdateState.Updated
                "unchanged" -> ListUpdateState.Unchanged
                "failed" -> ListUpdateState.Failed
                else -> null
            }
            if (dto.url == null || state == null) null else UpdateEvent.ListProgress(dto.url, state, dto.rules, dto.error)
        }

        else -> null
    }
}

@Serializable
private class PinnedDto(val app: String, val host: String, val since: Long)

fun parsePinned(text: String): List<PinnedHost> = reading("pinned") {
    json.decodeFromString<List<PinnedDto>>(text).map {
        val identity = AppIdentity.fromKey(it.app)
        PinnedHost(identity.packageName, it.host, Instant.ofEpochSecond(it.since), identity.profileSerial)
    }
}

fun parseAllowList(text: String): List<String> = reading("allow") { json.decodeFromString<List<String>>(text) }

@Serializable
private class IssueDto(val line: Int, val text: String, val kind: String, val reason: String? = null)

@Serializable
private class RulesCheckDto(val rules: Int, val issues: List<IssueDto>)

fun parseRulesCheck(text: String): RulesCheck = reading("rules check") {
    val dto = json.decodeFromString<RulesCheckDto>(text)
    RulesCheck(
        rules = dto.rules,
        issues = dto.issues.map {
            val kind = when (it.kind) {
                "unsupported", "cosmetic" -> RuleIssueKind.Unsupported
                "inapplicable" -> RuleIssueKind.Inapplicable
                "untrusted" -> RuleIssueKind.Untrusted
                else -> RuleIssueKind.Invalid
            }
            RuleIssue(it.line, it.text, kind, it.reason?.let(::ruleIssueReason))
        },
    )
}

private fun ruleIssueReason(value: String): RuleIssueReason {
    val wireCode = value.substringBefore(':')
    val code = when (wireCode) {
        "option" -> RuleIssueCode.Known.Option
        "malformed-directive" -> RuleIssueCode.Known.MalformedDirective
        "include-not-followed" -> RuleIssueCode.Known.IncludeNotFollowed
        "scriptlet-no-counterpart" -> RuleIssueCode.Known.ScriptletNoCounterpart
        "scriptlet-trust" -> RuleIssueCode.Known.ScriptletTrust
        "scriptlet-arguments" -> RuleIssueCode.Known.ScriptletArguments
        else -> RuleIssueCode.Other(wireCode)
    }
    val name = value.substringAfter(':', "").takeIf(String::isNotBlank)
    return RuleIssueReason(code, name)
}

@Serializable
private class CheckDto(
    val blocked: Boolean,
    val rule: String? = null,
    val source: String? = null,
    val exception: String? = null,
    @SerialName("exception_source") val exceptionSource: String? = null,
    val generation: String? = null,
)

fun parseCheck(text: String): RuleCheckResult = reading("check") {
    val obj = json.parseToJsonElement(text).jsonObject
    val dto = json.decodeFromJsonElement(CheckDto.serializer(), obj)
    RuleCheckResult(
        blocked = dto.blocked,
        rule = dto.rule,
        source = ruleSource(dto.source),
        exception = dto.exception,
        exceptionSource = ruleSource(dto.exceptionSource),
        hasExceptionField = "exception" in obj,
        generation = dto.generation,
    )
}

private fun ruleSource(source: String?): RuleSource? = when (source) {
    null -> null
    "rules" -> RuleSource.UserRules
    else -> RuleSource.List(source)
}

@Serializable
private class RuleTrialDto(
    val rule: String,
    val app: String,
    val host: String,
    val url: String? = null,
    val method: String? = null,
    val page: String? = null,
    val kind: String? = null,
)

internal fun encodeRuleTrial(rule: String, event: RequestEvent): String = json.encodeToString(
    RuleTrialDto(rule, event.appKey, event.host, event.url, event.method, event.page, event.kind),
)

@Serializable
private class RulePreviewDto(val matched: Boolean)

internal fun parseRulePreview(text: String): Boolean = reading("rules preview") { json.decodeFromString<RulePreviewDto>(text).matched }

@Serializable
private class RuleEditDto(val changed: Boolean)

internal fun parseRuleEdit(text: String): Boolean = reading("rules edit") { json.decodeFromString<RuleEditDto>(text).changed }

@Serializable
private class WatchDnsDto(
    val transport: String,
    @SerialName("query_type") val queryType: Int,
    val outcome: String,
    @SerialName("elapsed_ms") val elapsedMs: Long,
    val rcode: Int? = null,
) {
    fun observation(): DnsObservation? {
        val protocol = when (transport) {
            "udp" -> DnsTransport.Udp
            "tcp" -> DnsTransport.Tcp
            "doh" -> DnsTransport.Doh
            else -> return null
        }
        val result = when (outcome) {
            "reply" -> DnsOutcome.Reply
            "truncated" -> DnsOutcome.Truncated
            "blocked" -> DnsOutcome.Blocked
            "alias_blocked" -> DnsOutcome.AliasBlocked
            "failed" -> DnsOutcome.Failed
            else -> return null
        }
        return DnsObservation(protocol, queryType, result, elapsedMs, rcode)
    }
}

@Serializable
private class WatchDto(
    val time: Long,
    val app: String,
    val verdict: String,
    val host: String,
    val url: String? = null,
    val page: String? = null,
    val kind: String? = null,
    val reason: String? = null,
    val method: String? = null,
    val stage: String? = null,
    val dns: WatchDnsDto? = null,
    val action: String? = null,
    val generation: String? = null,
    @SerialName("matched_rule") val matchedRule: String? = null,
    val rewritten: Boolean = false,
    val incomplete: Boolean = false,
)

/**
 * One line of `abd watch --json`, given [id] if it is a request. Null for an
 * event this app does not know.
 */
fun parseWatchLine(line: String, id: Long): WatchEvent? = reading("watch") {
    val obj: JsonObject = json.parseToJsonElement(line).jsonObject
    val dropped = obj["dropped"]?.jsonPrimitive?.longOrNull
    if (dropped != null) return@reading WatchEvent.Dropped(dropped)
    val dto = json.decodeFromJsonElement(WatchDto.serializer(), obj)
    val dns = if (dto.stage == "dns") dto.dns?.observation() ?: return@reading null else null
    val verdict = when (dto.verdict) {
        "blocked" -> Verdict.Blocked
        "allowed" -> if (dns == null) Verdict.Allowed else Verdict.DnsReply
        "dns_failed" -> if (dns != null) Verdict.DnsFailed else return@reading null
        "host_blocked" -> Verdict.HostBlocked
        "passed" -> Verdict.Passed
        else -> return@reading null
    }
    val identity = AppIdentity.fromKey(dto.app)
    WatchEvent.Request(
        RequestEvent(
            id = id,
            time = Instant.ofEpochMilli(dto.time),
            packageName = identity.packageName,
            profileSerial = identity.profileSerial,
            verdict = verdict,
            host = dto.host,
            url = dto.url,
            page = dto.page,
            kind = dto.kind,
            reason = dto.reason?.let(::passReason),
            method = dto.method,
            dns = dns,
            stage = when (dto.stage) {
                "dns" -> DecisionStage.Dns
                "connection" -> DecisionStage.Connection
                "request" -> DecisionStage.Request
                "response" -> DecisionStage.Response
                else -> null
            },
            action = when (dto.action) {
                "temporary" -> LocalAction.Temporary
                "redirect" -> LocalAction.Redirect
                "substitute" -> LocalAction.Substitute
                else -> null
            },
            generation = dto.generation,
            matchedRule = dto.matchedRule,
            rewritten = dto.rewritten,
            incomplete = dto.incomplete,
        ),
    )
}

private fun passReason(name: String): PassReason = when (name) {
    "pinned" -> PassReason.Pinned
    "hosts_only" -> PassReason.DomainOnly
    "exclusions_pending" -> PassReason.ExclusionsPending
    "excluded" -> PassReason.Excluded
    "temporary" -> PassReason.Temporary
    "trusted" -> PassReason.Trusted
    "sensitive" -> PassReason.Sensitive
    "no_name" -> PassReason.NoName
    "untrusted" -> PassReason.Untrusted
    "unverified" -> PassReason.Unverified
    else -> PassReason.Other
}

@Serializable
private class BackupImportDto(
    val lists: Int,
    val rules: Int,
    val apps: Int,
    @SerialName("skipped_apps") val skippedApps: List<String> = emptyList(),
)

fun parseBackupImport(text: String): BackupImportSummary = reading("backup import") {
    val dto = json.decodeFromString<BackupImportDto>(text)
    BackupImportSummary(dto.lists, dto.rules, dto.apps, dto.skippedApps)
}

@Serializable
private class DnsConfigDto(
    val mode: String = "system",
    val server: String? = null,
    val bootstrap: List<String> = emptyList(),
    @SerialName("block_response") val blockResponse: String = "zero",
    @SerialName("cname_uncloaking") val cnameUncloaking: Boolean = true,
    @SerialName("block_dot_853") val blockDot853: Boolean = false,
)

fun parseDnsConfig(text: String): DnsConfig = reading("dns config") {
    val dto = json.decodeFromString<DnsConfigDto>(text)
    DnsConfig(
        mode = when (dto.mode) {
            "dot" -> DnsMode.Dot
            "doh" -> DnsMode.Doh
            else -> DnsMode.System
        },
        server = dto.server,
        bootstrap = dto.bootstrap,
        blockResponse = when (dto.blockResponse) {
            "nxdomain" -> DnsBlockMode.Nxdomain
            "refused" -> DnsBlockMode.Refused
            else -> DnsBlockMode.Zero
        },
        cnameUncloaking = dto.cnameUncloaking,
        blockDot853 = dto.blockDot853,
    )
}

@Serializable
private class StealthConfigDto(
    @SerialName("hide_referer") val hideReferer: Boolean = false,
    @SerialName("strip_tracking_params") val stripTrackingParams: Boolean = false,
    @SerialName("strip_client_data") val stripClientData: Boolean = false,
    @SerialName("send_gpc") val sendGpc: Boolean = false,
    @SerialName("block_third_party_cookies") val blockThirdPartyCookies: Boolean = false,
)

fun parseStealthConfig(text: String): li.mercury.adblocker.core.model.StealthConfig = reading("stealth config") {
    val dto = json.decodeFromString<StealthConfigDto>(text)
    li.mercury.adblocker.core.model.StealthConfig(
        hideReferer = dto.hideReferer,
        stripTrackingParams = dto.stripTrackingParams,
        stripClientData = dto.stripClientData,
        sendGpc = dto.sendGpc,
        blockThirdPartyCookies = dto.blockThirdPartyCookies,
    )
}

@Serializable
private class UserscriptDto(
    val id: String,
    val name: String,
    val version: String? = null,
    val description: String? = null,
    val enabled: Boolean = true,
    @SerialName("run_at") val runAt: String = "document-end",
    @SerialName("match_count") val matchCount: Int = 0,
    val bytes: Int = 0,
)

private fun UserscriptDto.toSummary() = li.mercury.adblocker.core.model.UserscriptSummary(
    id = id,
    name = name,
    version = version,
    description = description,
    enabled = enabled,
    runAt = runAt,
    matchCount = matchCount,
    bytes = bytes,
)

fun parseUserscripts(text: String): List<li.mercury.adblocker.core.model.UserscriptSummary> = reading("userscripts") {
    json.decodeFromString<List<UserscriptDto>>(text).map(UserscriptDto::toSummary)
}

fun parseUserscript(text: String): li.mercury.adblocker.core.model.UserscriptSummary = reading("userscript") {
    json.decodeFromString<UserscriptDto>(text).toSummary()
}

@Serializable
private class ProxyConfigDto(
    val mode: String = "off",
    val host: String? = null,
    val port: Int = 0,
    val username: String? = null,
    @SerialName("has_password") val hasPassword: Boolean = false,
    val bypass: List<String> = emptyList(),
    @SerialName("udp_direct_fallback") val udpDirectFallback: Boolean = false,
)

fun parseProxyConfig(text: String): li.mercury.adblocker.core.model.ProxyConfig = reading("proxy config") {
    val dto = json.decodeFromString<ProxyConfigDto>(text)
    li.mercury.adblocker.core.model.ProxyConfig(
        mode = when (dto.mode) {
            "socks5" -> li.mercury.adblocker.core.model.ProxyMode.Socks5
            "http" -> li.mercury.adblocker.core.model.ProxyMode.Http
            else -> li.mercury.adblocker.core.model.ProxyMode.Off
        },
        host = dto.host,
        port = dto.port,
        username = dto.username,
        hasPassword = dto.hasPassword,
        bypass = dto.bypass,
        udpDirectFallback = dto.udpDirectFallback,
    )
}

@Serializable
private class TemporaryCommandDto(
    val action: String,
    val app: String? = null,
    val host: String? = null,
    val mode: String? = null,
    val address: String? = null,
    val minutes: Int? = null,
    val id: String? = null,
)

private val temporaryModes = mapOf(
    "allow_host" to TemporaryMode.AllowHost,
    "allow_path" to TemporaryMode.AllowPath,
    "skip_https" to TemporaryMode.SkipHttps,
)

internal fun encodeTemporary(change: TemporaryChange): String = json.encodeToString(
    when (change) {
        TemporaryChange.List -> TemporaryCommandDto("list")

        is TemporaryChange.Revoke -> TemporaryCommandDto("revoke", id = change.id)

        is TemporaryChange.Grant -> TemporaryCommandDto(
            "grant",
            change.app.key,
            change.host,
            temporaryModes.entries.first { it.value == change.mode }.key,
            change.address,
            change.minutes,
        )
    },
)

@Serializable
private class TemporaryStateDto(val entries: List<TemporaryEntryDto>, val issue: String?)

@Serializable
private class TemporaryEntryDto(
    val id: String,
    val app: String,
    val host: String,
    val mode: String,
    val address: String?,
    @SerialName("remaining_ms") val remainingMs: Long,
)

internal fun parseTemporary(text: String): TemporaryState = reading("temporary") {
    val dto = json.decodeFromString<TemporaryStateDto>(text)
    val issue = when (dto.issue) {
        null -> null
        "inactive" -> TemporaryIssue.Inactive
        "full" -> TemporaryIssue.Full
        "conflict" -> TemporaryIssue.Conflict
        else -> throw IllegalArgumentException()
    }
    val entries = dto.entries.map {
        val mode = requireNotNull(temporaryModes[it.mode])
        require((mode == TemporaryMode.AllowPath) == (it.address != null))
        require(it.remainingMs in 1..3_600_000L && it.id.matches(Regex("[0-9a-f]{32}")))
        TemporaryEntry(it.id, AppIdentity.fromKey(it.app), it.host, mode, it.address, it.remainingMs)
    }
    TemporaryState(entries, issue)
}
