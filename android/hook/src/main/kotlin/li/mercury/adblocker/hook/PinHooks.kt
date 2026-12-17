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

import android.annotation.SuppressLint
import android.util.Log
import io.github.libxposed.api.XposedInterface
import io.github.libxposed.api.XposedInterface.ExceptionMode
import io.github.libxposed.api.error.XposedFrameworkError
import org.lsposed.hiddenapibypass.HiddenApiBypass
import java.lang.reflect.Method
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Finds the certificate checks of the process and hooks each once.
 *
 * Android's classes are hooked by their known signatures, verified against
 * the platform sources of every version the app runs on; a class or
 * method that is not there is left alone. Their members are hidden API,
 * and are looked up through [HiddenApiBypass], which leaves the app's own
 * access to hidden API as it was.
 */
internal class PinHooks(private val xposed: XposedInterface, private val platform: AndroidPlatformTrust) {
    private val policy = PinPolicy(LocalAuthority(::processStores, ::processMountInfo), platform)
    private val hooked: MutableSet<Method> = ConcurrentHashMap.newKeySet()

    // The app's trust manager classes already looked at: an app makes few,
    // and the same ones for each SSLContext.
    private val looked: MutableSet<Class<*>> = ConcurrentHashMap.newKeySet()

    private val validatedChainHooker = ValidatedChainHooker(policy)
    private val appTrustManagerHooker = TrustManagerHooker(policy) { false }

    // The app's default trust manager is left to fail: it is what the
    // policy validates with, and its pins are Network Security Config's.
    private val platformTrustManagerHooker = TrustManagerHooker(policy) { it === platform.manager }
    private val sslContextHooker = SslContextHooker(::hookAppTrustManagers)
    private val okHttpPinHooker = OkHttpPinHooker(policy)

    /**
     * Atomically replaces hooks carried over from the previous module
     * generation on API 102+ hot reload, unhooking any unknown handles so old
     * classloaders are never retained.
     */
    fun reattach(handles: List<XposedInterface.HookHandle>): Int {
        if (xposed.apiVersion >= XposedInterface.API_102) {
            var replaced = 0
            for (handle in handles) {
                val id = handle.id
                val hooker = hookerFor(id)
                if (hooker == null) {
                    unhookQuietly(handle)
                    continue
                }
                try {
                    handle.replaceHook(hooker)
                    val method = handle.executable as? Method
                    if (method != null) {
                        hooked.add(method)
                        if (id == HOOK_APP_TRUST_MANAGER) looked.add(method.declaringClass)
                    }
                    replaced++
                } catch (e: RuntimeException) {
                    warn("a certificate check could not be reloaded", e)
                    unhookQuietly(handle)
                } catch (e: XposedFrameworkError) {
                    warn("a certificate check could not be reloaded", e)
                    unhookQuietly(handle)
                }
            }
            return replaced
        }
        handles.forEach(::unhookQuietly)
        return 0
    }

    private fun hookerFor(id: String?): XposedInterface.Hooker? = when (id) {
        HOOK_NETWORK_SECURITY_PINS -> validatedChainHooker
        HOOK_PLATFORM_TRUST_MANAGER -> platformTrustManagerHooker
        HOOK_SSL_CONTEXT_INIT -> sslContextHooker
        HOOK_APP_TRUST_MANAGER -> appTrustManagerHooker
        HOOK_OKHTTP_PIN -> okHttpPinHooker
        else -> null
    }

    private fun unhookQuietly(handle: XposedInterface.HookHandle) {
        try {
            handle.unhook()
        } catch (e: RuntimeException) {
            warn("an old certificate check could not be unhooked", e)
        } catch (e: XposedFrameworkError) {
            warn("an old certificate check could not be unhooked", e)
        }
    }

    /** Hooks Android's checks, once per process. Returns how many were hooked. */
    fun installPlatform(): Int = listOf(
        ::hookNetworkSecurityPins,
        ::hookSslContextInit,
    ).plus(platformTrustManagers.map { name -> { hookPlatformTrustManager(name) } }).sumOf { install ->
        // Each on its own: a check that is not where it is looked for leaves
        // the others hooked.
        try {
            install()
        } catch (e: Exception) {
            warn("a certificate check is not where it was looked for", e)
            0
        } catch (e: LinkageError) {
            warn("a certificate check is not where it was looked for", e)
            0
        }
    }

    /**
     * Hooks OkHttp's pinner where the app has it under its own name, which
     * only an app that does not obfuscate OkHttp keeps.
     */
    fun installOkHttp(loader: ClassLoader): Int {
        val pinner = try {
            Class.forName(OKHTTP_PINNER, false, loader)
        } catch (_: ClassNotFoundException) {
            return 0
        }
        return pinner.declaredMethods.filter(::isOkHttpCheck).count { hook(HOOK_OKHTTP_PIN, it, okHttpPinHooker) }
    }

    @SuppressLint("PrivateApi")
    private fun hookNetworkSecurityPins(): Int {
        val type = Class.forName("android.security.net.config.NetworkSecurityTrustManager")
        val checkPins = HiddenApiBypass.getDeclaredMethod(type, "checkPins", List::class.java)
        if (!hook(HOOK_NETWORK_SECURITY_PINS, checkPins, validatedChainHooker)) return 0
        // A private method can be compiled into its callers in the boot
        // image, where a hook on it is never reached; its callers are the
        // server checks of the same class.
        HiddenApiBypass.getDeclaredMethods(type)
            .filterIsInstance<Method>()
            .filter { it.name == "checkServerTrusted" }
            .forEach(::deoptimize)
        return 1
    }

    private fun deoptimize(method: Method) {
        try {
            if (!xposed.deoptimize(method)) warn("a certificate check could not be deoptimized", null)
        } catch (e: RuntimeException) {
            // The method keeps its compiled code: the hook may then not be
            // reached through it, and nothing else changes.
            warn("a certificate check could not be deoptimized", e)
        } catch (e: XposedFrameworkError) {
            warn("a certificate check could not be deoptimized", e)
        }
    }

    @SuppressLint("PrivateApi")
    private fun hookPlatformTrustManager(name: String): Int {
        val type = Class.forName(name, false, null)
        return platformServerChecks(HiddenApiBypass.getDeclaredMethods(type)).count {
            hook(HOOK_PLATFORM_TRUST_MANAGER, it, platformTrustManagerHooker)
        }
    }

    private fun hookSslContextInit(): Int {
        val init = SSLContext::class.java.getMethod(
            "init",
            Array<KeyManager>::class.java,
            Array<TrustManager>::class.java,
            SecureRandom::class.java,
        )
        return if (hook(HOOK_SSL_CONTEXT_INIT, init, sslContextHooker)) 1 else 0
    }

    /** Hooks the checks of the trust managers the app wrote, from its class up to Android's. */
    private fun hookAppTrustManagers(managers: Array<*>) {
        for (manager in managers.filterIsInstance<X509TrustManager>()) {
            var type: Class<*>? = manager.javaClass
            while (type != null && isAppClass(type) && looked.add(type)) {
                type.declaredMethods.filter(::isServerCheck).forEach {
                    hook(HOOK_APP_TRUST_MANAGER, it, appTrustManagerHooker)
                }
                type = type.superclass
            }
        }
    }

    private fun hook(id: String, method: Method, hooker: XposedInterface.Hooker): Boolean {
        // A method is tried once, so that one that cannot be hooked is not
        // tried, and reported, at every SSLContext.
        if (!hooked.add(method)) return false
        return try {
            val builder = xposed.hook(method).setExceptionMode(ExceptionMode.PROTECTIVE)
            if (xposed.apiVersion >= XposedInterface.API_102) builder.setId(id)
            builder.intercept(hooker)
            true
        } catch (e: RuntimeException) {
            warn("a certificate check cannot be hooked", e)
            false
        } catch (e: XposedFrameworkError) {
            warn("a certificate check could not be hooked", e)
            false
        }
    }

    // Names no host, app or certificate: only what failed, and its type.
    private fun warn(what: String, e: Throwable?) = xposed.log(Log.WARN, TAG, if (e == null) what else "$what (${e.javaClass.simpleName})")

    companion object {
        const val TAG = "ADBlocker"

        internal const val HOOK_NETWORK_SECURITY_PINS = "network_security_pins"
        internal const val HOOK_PLATFORM_TRUST_MANAGER = "platform_trust_manager"
        internal const val HOOK_SSL_CONTEXT_INIT = "ssl_context_init"
        internal const val HOOK_APP_TRUST_MANAGER = "app_trust_manager"
        internal const val HOOK_OKHTTP_PIN = "okhttp_pin"
    }
}
