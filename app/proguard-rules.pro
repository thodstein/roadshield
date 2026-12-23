# RoadShield app ProGuard rules.

# kotlinx.serialization
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.**
-keepclassmembers class com.roadshield.** {
    *** Companion;
}
-keepclasseswithmembers class com.roadshield.** {
    kotlinx.serialization.KSerializer serializer(...);
}

# OkHttp / Okio
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn org.conscrypt.**
-dontwarn org.bouncycastle.**
-dontwarn org.openjsse.**

# EdDSA-Java (Ed25519 signatures for local Wi-Fi sync handshake)
-keep class net.i2p.crypto.eddsa.** { *; }
-dontwarn net.i2p.crypto.eddsa.**
-dontwarn sun.security.x509.**

# libbox (sing-box gomobile AAR, AmneziaWG build) — keep generated Java bindings.
-keep class libbox.** { *; }
-keep interface libbox.** { *; }
-keep class go.** { *; }
-dontwarn libbox.**
-dontwarn go.**
