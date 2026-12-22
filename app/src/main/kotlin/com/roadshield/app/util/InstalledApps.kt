package com.roadshield.app.util

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager

data class AppEntry(
    val packageName: String,
    val label: String,
    val excluded: Boolean,
)

object InstalledApps {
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
                val label = runCatching { pm.getApplicationLabel(info).toString() }.getOrDefault(info.packageName)
                val isSystem = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                AppEntry(
                    packageName = info.packageName,
                    label = if (isSystem) "$label (система)" else label,
                    excluded = info.packageName in excludedPackages,
                )
            }.sortedBy { it.label.lowercase() }
            .toList()
    }
}
