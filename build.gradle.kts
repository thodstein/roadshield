plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.kotlin.android) apply false
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.kotlin.serialization) apply false
    alias(libs.plugins.kotlin.compose) apply false
    alias(libs.plugins.detekt)
    alias(libs.plugins.ktlint) apply false
}

detekt {
    buildUponDefaultConfig = true
    config.setFrom(files("config/detekt/detekt.yml"))
    baseline = file("config/detekt/baseline.xml")
    source.setFrom(
        "app/src/main/kotlin",
        "app/src/test/kotlin",
        "core-network/src/main/kotlin",
        "core-network/src/test/kotlin",
        "core-warp/src/main/kotlin",
        "core-warp/src/test/kotlin",
        "core-health/src/main/kotlin",
        "core-health/src/test/kotlin",
        "core-storage/src/main/kotlin",
        "core-storage/src/test/kotlin",
    )
    parallel = true
}

tasks.withType<io.gitlab.arturbosch.detekt.Detekt>().configureEach {
    jvmTarget = "17"
}

subprojects {
    apply(plugin = "org.jlleitschuh.gradle.ktlint")
    extensions.configure<org.jlleitschuh.gradle.ktlint.KtlintExtension> {
        version.set("1.8.0")
        android.set(true)
        ignoreFailures.set(false)
        filter {
            exclude("**/build/**")
            exclude("**/generated/**")
        }
    }
}

tasks.register("ktlintAll") {
    group = "verification"
    description = "Runs ktlint checks for all Android/JVM modules."
    dependsOn(
        "app:ktlintCheck",
        "core-network:ktlintCheck",
        "core-warp:ktlintCheck",
        "core-health:ktlintCheck",
        "core-storage:ktlintCheck",
    )
}
