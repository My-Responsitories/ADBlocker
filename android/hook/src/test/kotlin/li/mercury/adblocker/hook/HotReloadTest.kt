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

package li.mercury.adblocker.hook

import io.github.libxposed.api.XposedInterface
import java.lang.reflect.Executable
import java.lang.reflect.InvocationHandler
import java.lang.reflect.Proxy
import java.security.SecureRandom
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class HotReloadTest {
    private class FakeHandle(
        private val exec: Executable,
        private val hookId: String?,
        private val failReplace: Boolean = false,
    ) : XposedInterface.HookHandle {
        var replacedWith: XposedInterface.Hooker? = null
        var unhooked: Boolean = false

        override fun getExecutable(): Executable = exec

        override fun unhook() {
            unhooked = true
        }

        override fun getId(): String? = hookId

        override fun replaceHook(hooker: XposedInterface.Hooker): XposedInterface.HookHandle {
            if (failReplace) throw IllegalStateException("stale handle")
            replacedWith = hooker
            return this
        }
    }

    private fun fakeXposed(apiVersion: Int = XposedInterface.API_102): Pair<XposedInterface, MutableList<Pair<Executable, String?>>> {
        val hooked = mutableListOf<Pair<Executable, String?>>()
        val proxy = Proxy.newProxyInstance(
            XposedInterface::class.java.classLoader,
            arrayOf(XposedInterface::class.java),
            InvocationHandler { _, method, args ->
                when (method.name) {
                    "getApiVersion" -> apiVersion

                    "log" -> Unit

                    "deoptimize" -> true

                    "hook" -> {
                        val exec = args!![0] as Executable
                        var id: String? = null
                        object : XposedInterface.HookBuilder {
                            override fun setPriority(priority: Int) = this
                            override fun setExceptionMode(mode: XposedInterface.ExceptionMode) = this
                            override fun setId(newId: String?): XposedInterface.HookBuilder {
                                id = newId
                                return this
                            }

                            override fun intercept(hooker: XposedInterface.Hooker): XposedInterface.HookHandle {
                                hooked.add(exec to id)
                                return FakeHandle(exec, id)
                            }
                        }
                    }

                    else -> throw UnsupportedOperationException(method.name)
                }
            },
        ) as XposedInterface
        return proxy to hooked
    }

    @Test
    fun reattachReplacesKnownHandlesAndUnhooksUnknownOrFailed() {
        val (xposed, _) = fakeXposed()
        val hooks = PinHooks(xposed, AndroidPlatformTrust())
        val sslInit = SSLContext::class.java.getMethod(
            "init",
            Array<KeyManager>::class.java,
            Array<TrustManager>::class.java,
            SecureRandom::class.java,
        )
        val dummy = Any::class.java.getMethod("toString")

        val pins = FakeHandle(dummy, PinHooks.HOOK_NETWORK_SECURITY_PINS)
        val platformTm = FakeHandle(dummy, PinHooks.HOOK_PLATFORM_TRUST_MANAGER)
        val ssl = FakeHandle(sslInit, PinHooks.HOOK_SSL_CONTEXT_INIT)
        val appTm = FakeHandle(dummy, PinHooks.HOOK_APP_TRUST_MANAGER)
        val okHttp = FakeHandle(dummy, PinHooks.HOOK_OKHTTP_PIN)
        val unknown = FakeHandle(dummy, "legacy_unknown_id")
        val noId = FakeHandle(dummy, null)
        val failing = FakeHandle(dummy, PinHooks.HOOK_OKHTTP_PIN, failReplace = true)

        val replaced = hooks.reattach(listOf(pins, platformTm, ssl, appTm, okHttp, unknown, noId, failing))

        assertEquals(5, replaced)
        assertIs<ValidatedChainHooker>(pins.replacedWith)
        assertIs<TrustManagerHooker>(platformTm.replacedWith)
        assertIs<SslContextHooker>(ssl.replacedWith)
        assertIs<TrustManagerHooker>(appTm.replacedWith)
        assertIs<OkHttpPinHooker>(okHttp.replacedWith)
        assertTrue(unknown.unhooked)
        assertTrue(noId.unhooked)
        assertTrue(failing.unhooked)
    }

    @Test
    fun reattachedMethodIsNotRehookedByInstallPlatform() {
        val (xposed, hooked) = fakeXposed()
        val hooks = PinHooks(xposed, AndroidPlatformTrust())
        val sslInit = SSLContext::class.java.getMethod(
            "init",
            Array<KeyManager>::class.java,
            Array<TrustManager>::class.java,
            SecureRandom::class.java,
        )
        val ssl = FakeHandle(sslInit, PinHooks.HOOK_SSL_CONTEXT_INIT)

        assertEquals(1, hooks.reattach(listOf(ssl)))
        assertNotNull(ssl.replacedWith)

        hooks.installPlatform()
        assertTrue(hooked.none { it.first == sslInit })
    }
}
