package com.roadshield.core.network.libbox

import java.lang.reflect.Proxy

data class TrafficStats(
    val uploadBytes: Long = 0,
    val downloadBytes: Long = 0,
)

/**
 * Abstraction over the sing-box core (libbox.aar, AmneziaWG fork).
 */
interface SingBoxCore {
    /** Starts sing-box with the generated JSON config. Returns true when the core started. */
    fun start(
        configJson: String,
        workingDir: String,
        platform: Any? = null,
    ): Boolean

    fun stop()

    fun isRunning(): Boolean

    /** Switches a selector outbound through the local Clash API (127.0.0.1:9090). */
    fun switchOutbound(
        groupTag: String,
        outboundTag: String,
    ): Boolean

    fun trafficStats(): TrafficStats
}

class SingBoxCoreUnavailableException(
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)

/**
 * Real libbox adapter loaded reflectively so the Android app compiles and runs without the
 * native AAR present; when `libbox.aar` (built from the AmneziaWG-enabled sing-box fork) is
 * placed into `core-network/libs/` and the module depends on it, this adapter drives the real core:
 *   io.nekohasekai.libbox.Libbox.newService(configJson, platform) -> Libbox.start()
 *   io.nekohasekai.libbox.Libbox.close() on stop.
 */
class LibboxSingBoxCore(
    private val classLoader: ClassLoader = LibboxSingBoxCore::class.java.classLoader!!,
) : SingBoxCore {
    private var service: Any? = null

    @Volatile
    private var running: Boolean = false

    override fun start(
        configJson: String,
        workingDir: String,
        platform: Any?,
    ): Boolean {
        if (running) return true
        val libboxClass =
            try {
                Class.forName("io.nekohasekai.libbox.Libbox", true, classLoader)
            } catch (_: ClassNotFoundException) {
                throw SingBoxCoreUnavailableException(
                    "libbox.aar не подключён: соберите sing-box с AmneziaWG (gomobile) и добавьте AAR в core-network/libs/",
                )
            }
        return try {
            val platformObject = platform ?: defaultPlatform(libboxClass)
            val newService =
                libboxClass.methods.firstOrNull {
                    it.name == "newService" && it.parameterCount == 2 && it.parameterTypes[0] == String::class.java
                } ?: throw SingBoxCoreUnavailableException("libbox API: newService(String, PlatformInterface) not found")
            val instance = newService.invoke(null, configJson, platformObject)
            service = instance
            val startMethod = libboxClass.methods.firstOrNull { it.name == "start" && it.parameterCount == 0 }
            if (startMethod != null) {
                startMethod.invoke(null)
            } else {
                val startOnService =
                    instance?.javaClass?.methods?.firstOrNull { it.name == "start" && it.parameterCount == 0 }
                        ?: throw SingBoxCoreUnavailableException("libbox API: start() not found")
                startOnService.invoke(instance)
            }
            running = true
            true
        } catch (err: SingBoxCoreUnavailableException) {
            throw err
        } catch (err: Exception) {
            throw SingBoxCoreUnavailableException("Не удалось запустить libbox: ${err.javaClass.simpleName}", err)
        }
    }

    override fun stop() {
        if (!running) return
        val libboxClass = runCatching { Class.forName("io.nekohasekai.libbox.Libbox", true, classLoader) }.getOrNull()
        runCatching {
            val closeMethod = libboxClass?.methods?.firstOrNull { it.name == "close" && it.parameterCount == 0 }
            closeMethod?.invoke(null)
        }
        runCatching {
            service
                ?.javaClass
                ?.methods
                ?.firstOrNull { it.name == "close" && it.parameterCount == 0 }
                ?.invoke(service)
        }
        service = null
        running = false
    }

    override fun isRunning(): Boolean = running

    override fun switchOutbound(
        groupTag: String,
        outboundTag: String,
    ): Boolean {
        if (!running) return false
        return runCatching {
            val libboxClass = Class.forName("io.nekohasekai.libbox.Libbox", true, classLoader)
            val method =
                libboxClass.methods.firstOrNull {
                    it.name == "selectOutbound" && it.parameterCount == 2 && it.parameterTypes[0] == String::class.java
                } ?: return false
            method.invoke(null, groupTag, outboundTag)
            true
        }.getOrDefault(false)
    }

    override fun trafficStats(): TrafficStats = TrafficStats()

    private fun defaultPlatform(libboxClass: Class<*>): Any? {
        val platformInterface =
            runCatching {
                Class.forName("io.nekohasekai.libbox.PlatformInterface", true, classLoader)
            }.getOrNull() ?: return null
        return Proxy.newProxyInstance(classLoader, arrayOf(platformInterface)) { _, method, _ ->
            when (method.returnType) {
                Boolean::class.javaPrimitiveType -> false
                Int::class.javaPrimitiveType -> 0
                Long::class.javaPrimitiveType -> 0L
                String::class.java -> ""
                else -> null
            }
        }
    }
}
