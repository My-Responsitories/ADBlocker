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

package li.mercury.adblocker.feature.activity.impl

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import li.mercury.adblocker.core.model.DnsObservation
import li.mercury.adblocker.core.model.DnsOutcome
import li.mercury.adblocker.core.model.DnsTransport
import li.mercury.adblocker.core.ui.isolateLtr

@Composable
internal fun DnsSummary(dns: DnsObservation, app: String, icon: ImageVector, label: String, color: Color) {
    Column {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            Icon(icon, contentDescription = null, Modifier.size(16.dp), tint = color)
            Text(label, color = color, style = MaterialTheme.typography.bodyMedium)
        }
        val type = dns.questionLabel()
        val code = dns.rcode?.takeIf { it != 0 && dns.outcome == DnsOutcome.Reply }?.let { " · " + isolateLtr(responseName(it)) }.orEmpty()
        Text("$type$code · $app", maxLines = 1, overflow = TextOverflow.Ellipsis, style = MaterialTheme.typography.bodySmall)
    }
}

private fun DnsObservation.questionLabel(): String {
    val protocol = when (transport) {
        DnsTransport.Udp -> "UDP"
        DnsTransport.Tcp -> "TCP"
        DnsTransport.Doh -> "DoH"
    }
    return isolateLtr("$protocol · ${queryName(queryType)}")
}

@Composable
internal fun DnsFacts(dns: DnsObservation) {
    Surface(
        modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
        shape = MaterialTheme.shapes.large,
        color = MaterialTheme.colorScheme.surfaceContainer,
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(dns.questionLabel(), style = MaterialTheme.typography.titleSmall)
                Text(stringResource(R.string.feature_activity_dns_time, dns.elapsedMs), style = MaterialTheme.typography.titleSmall.copy(fontFeatureSettings = "tnum"))
            }
            Text(stringResource(dns.explanation()), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            dns.rcode?.let {
                Text(isolateLtr("${responseName(it)} ($it)"), style = MaterialTheme.typography.bodyMedium, fontFamily = FontFamily.Monospace)
            }
        }
    }
}

private fun DnsObservation.explanation() = when (outcome) {
    DnsOutcome.Blocked -> R.string.feature_activity_dns_local

    DnsOutcome.AliasBlocked -> R.string.feature_activity_dns_alias

    DnsOutcome.Failed -> R.string.feature_activity_dns_failure

    DnsOutcome.Truncated -> R.string.feature_activity_dns_retry

    DnsOutcome.Reply -> when (rcode) {
        0 -> R.string.feature_activity_dns_answer
        3 -> R.string.feature_activity_dns_missing
        else -> R.string.feature_activity_dns_error
    }
}

internal fun queryName(type: Int): String = when (type) {
    1 -> "A"
    2 -> "NS"
    5 -> "CNAME"
    6 -> "SOA"
    12 -> "PTR"
    15 -> "MX"
    16 -> "TXT"
    28 -> "AAAA"
    33 -> "SRV"
    64 -> "SVCB"
    65 -> "HTTPS"
    255 -> "ANY"
    else -> "TYPE$type"
}

private fun responseName(code: Int): String = when (code) {
    0 -> "NOERROR"
    1 -> "FORMERR"
    2 -> "SERVFAIL"
    3 -> "NXDOMAIN"
    4 -> "NOTIMP"
    5 -> "REFUSED"
    else -> "RCODE"
}
