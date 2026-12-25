package com.roadshield.app.util

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager

enum class AppCategory(
    val title: String,
) {
    ALL("Все"),
    BANKS("Банки"),
    GOSUSLUGI("Госуслуги"),
    TRANSPORT("Транспорт"),
    NAVIGATORS("Навигаторы"),
    EXCLUDED("Исключённые"),
}

data class AppEntry(
    val packageName: String,
    val label: String,
    val excluded: Boolean,
    val category: AppCategory = AppCategory.ALL,
)

object InstalledApps {
    private val bankHints =
        listOf(
            "sberbank",
            "tinkoff",
            "tbank",
            "alfabank",
            "vtb",
            "sovcom",
            "raiffeisen",
            "gazprombank",
            "ozon.bank",
            "yandex.bank",
            "psb",
            "rshb",
            "openbank",
            "rosbank",
            "mtsbank",
            "uralsib",
            "akbars",
            "mkb",
            "bcs",
            "bank",
            "pay",
        )

    private val govHints =
        listOf(
            "gosuslugi",
            "nalog",
            "fns",
            "mos.ru",
            "mosru",
            "emias",
            "pfr",
            "sfr",
            "fssp",
            "gibdd",
            "russianpost",
            "mvd",
        )

    private val transportHints =
        listOf(
            "rzd",
            "aeroflot",
            "pobeda",
            "s7",
            "uralairlines",
            "utair",
            "aviasales",
            "tutu",
            "yandex.taxi",
            "yango",
            "maxim",
            "citymobil",
            "delimobil",
            "belkacar",
            "citydrive",
            "yandex.drive",
            "metro",
            "wildberries",
            "ozon",
            "avito",
        )

    private val navigatorHints =
        listOf(
            "yandexmaps",
            "yandexnavi",
            "maps.yandex",
            "2gis",
            "dublgis",
            "navitel",
            "google.android.apps.maps",
        )

    fun classify(
        packageName: String,
        label: String,
    ): AppCategory {
        val pkg = packageName.lowercase()
        val lbl = label.lowercase()
        return when {
            govHints.any { pkg.contains(it) || lbl.contains(it) } ||
                lbl.contains("госуслуг") || lbl.contains("налог") || lbl.contains("почта россии") -> AppCategory.GOSUSLUGI
            navigatorHints.any { pkg.contains(it) } ||
                lbl.contains("навигатор") || lbl.contains("2гис") || lbl.contains("карты") -> AppCategory.NAVIGATORS
            transportHints.any { pkg.contains(it) } ||
                lbl.contains("ржд") || lbl.contains("аэрофлот") || lbl.contains("победа") ||
                lbl.contains("такси") || lbl.contains("авиасейлс") -> AppCategory.TRANSPORT
            bankHints.any { pkg.contains(it) } ||
                lbl.contains("банк") || lbl.contains("сбер") || lbl.contains("т-банк") ||
                lbl.contains("тинькофф") || lbl.contains("альфа") || lbl.contains("втб") -> AppCategory.BANKS
            else -> AppCategory.ALL
        }
    }

    fun isRecommendedExclusion(entry: AppEntry): Boolean =
        entry.category in setOf(AppCategory.BANKS, AppCategory.GOSUSLUGI, AppCategory.TRANSPORT, AppCategory.NAVIGATORS)

    fun load(
        context: Context,
        excludedPackages: Set<String>,
    ): List<AppEntry> {
        val pm = context.packageManager
        val apps = runCatching { pm.getInstalledApplications(PackageManager.GET_META_DATA) }.getOrDefault(emptyList())
        return apps
            .asSequence()
            .filter { it.packageName != context.packageName }
            .map { info ->
                val rawLabel = runCatching { pm.getApplicationLabel(info).toString() }.getOrDefault(info.packageName)
                val isSystem = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                AppEntry(
                    packageName = info.packageName,
                    label = if (isSystem) "$rawLabel (система)" else rawLabel,
                    excluded = info.packageName in excludedPackages,
                    category = classify(info.packageName, rawLabel),
                )
            }.sortedBy { it.label.lowercase() }
            .toList()
    }
}
