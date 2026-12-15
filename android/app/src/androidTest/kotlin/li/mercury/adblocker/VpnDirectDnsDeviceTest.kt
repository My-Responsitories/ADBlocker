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

package li.mercury.adblocker

import android.net.VpnService
import androidx.test.platform.app.InstrumentationRegistry
import dagger.hilt.android.EntryPointAccessors
import kotlinx.coroutines.flow.filterIsInstance
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.mapNotNull
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.withTimeout
import li.mercury.adblocker.core.model.AppIdentity
import li.mercury.adblocker.core.model.DnsOutcome
import li.mercury.adblocker.core.model.DnsTransport
import li.mercury.adblocker.core.model.FilterMethod
import li.mercury.adblocker.core.model.TemporaryChange
import li.mercury.adblocker.core.model.TemporaryMode
import li.mercury.adblocker.core.model.VpnState
import li.mercury.adblocker.core.model.WatchEvent
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/** Requires the Android emulator DNS relay on 10.0.2.3, reachable over both transports. */
class VpnDirectDnsDeviceTest {
    @Test
    fun givenAnAppsOwnResolver_whenBlockedThenTemporarilyAllowed_thenBothTransportsReportOneDecision() = runDeviceTest {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        val probe = instrumentation.context.packageName
        val services = EntryPointAccessors.fromApplication(context, VpnDeviceDependencies::class.java)
        val vpn = services.vpn()
        val abd = services.abd()
        assertNull(VpnService.prepare(context), "Grant VPN consent on the test emulator")
        services.userData().setFilterMethod(FilterMethod.Vpn)
        check(abd.apps().isEmpty() && abd.userRules().isEmpty()) { "The device check needs a fresh installation" }
        val directTransports = listOf(DnsTransport.Udp, DnsTransport.Tcp)
        suspend fun lookups(selected: Boolean, result: String) {
            for (transport in directTransports) {
                assertEquals("$selected $result", fetch(context, probe, selected, directDns = transport), transport.name)
            }
        }

        lookups(false, "answer")
        try {
            abd.addApp(probe)
            abd.setUserRules("||example.com^\n")
            abd.setActivityBuffer(true)
            vpn.start()
            withTimeout(15_000) { vpn.status.first { it.state == VpnState.On } }
            lookups(true, "blocked")
            abd.temporary(TemporaryChange.Grant(AppIdentity(probe), "example.com", TemporaryMode.AllowHost, null, 5))
            lookups(true, "answer")
            val queries = withTimeout(8_000) {
                abd.watch(probe).filterIsInstance<WatchEvent.Request>().mapNotNull {
                    it.event.takeIf { event -> event.packageName == probe && event.host == "example.com" }?.dns
                }.take(4).toList()
            }
            assertEquals(directTransports + directTransports, queries.map { it.transport })
            assertEquals(List(2) { DnsOutcome.Blocked } + List(2) { DnsOutcome.Reply }, queries.map { it.outcome })
            assertEquals(List(4) { 1 }, queries.map { it.queryType })
        } finally {
            vpn.stop()
            abd.setActivityBuffer(false)
            abd.removeApp(probe)
            abd.setUserRules("")
        }
    }
}
