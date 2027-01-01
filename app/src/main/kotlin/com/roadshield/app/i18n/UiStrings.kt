package com.roadshield.app.i18n

import androidx.compose.runtime.mutableStateOf

/**
 * Runtime RU/EN localization (P1.7).
 *
 * Russian strings remain the canonical keys in code; when language is "en" every composable
 * `Text` (via [com.roadshield.app.ui.components.AppText]) and component label is translated
 * through the generated dictionary [EnTranslations]. Unknown strings fall back to Russian.
 */
object UiStrings {
    enum class Language(
        val code: String,
        val title: String,
    ) {
        RU("ru", "Русский"),
        EN("en", "English"),
    }

    private val languageState = mutableStateOf(Language.RU)

    val language: Language
        get() = languageState.value

    fun normalize(code: String?): Language =
        when (code?.trim()?.lowercase()) {
            "en", "en-us", "en-gb" -> Language.EN
            else -> Language.RU
        }

    fun apply(code: String?) {
        languageState.value = normalize(code)
    }

    /** Composable-friendly translation reading the observable language state. */
    fun translate(text: String): String = translate(text, languageState.value.code)

    /** Pure translation helper (also used by unit tests). */
    fun translate(
        text: String,
        languageCode: String,
    ): String {
        if (languageCode != Language.EN.code || text.isEmpty()) return text
        EnTranslations.exact[text]?.let { return it }
        for ((pattern, replacement, _) in dynamicPatterns()) {
            if (pattern.matches(text)) return pattern.replace(text, replacement)
        }
        return text
    }

    private val regexCache: List<Triple<Regex, String, String>> by lazy {
        EnTranslations.dynamic.map { (source, pattern, replacement) ->
            Triple(Regex(pattern), replacement, source)
        }
    }

    private fun dynamicPatterns(): List<Triple<Regex, String, String>> = regexCache

    /** Static test/CI helper: number of translated dictionary entries. */
    fun dictionarySize(): Int = EnTranslations.exact.size + EnTranslations.dynamic.size
}
