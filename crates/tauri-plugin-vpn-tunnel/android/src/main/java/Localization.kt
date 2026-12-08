package dev.matswuuu.vpn.tunnel

import android.content.Context
import android.content.res.Configuration
import java.util.Locale as JavaLocale

/** `context` reading string resources in `localeTag` (BCP 47); empty = unchanged. */
fun Context.localizedFor(localeTag: String): Context {
  if (localeTag.isBlank()) return this
  val config = Configuration(resources.configuration)
  config.setLocale(JavaLocale.forLanguageTag(localeTag))
  return createConfigurationContext(config)
}
