// Top-level Gradle build configuration for LinkPulse Android (pure controller, pure FOSS).
// See docs/compliance/ios_gplv3_review.md: strictly pure FOSS dependencies only.
plugins {
    id("com.android.application") version "8.7.3" apply false
    id("org.jetbrains.kotlin.android") version "2.0.21" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.0.21" apply false
    id("org.jetbrains.kotlin.plugin.serialization") version "2.0.21" apply false
}
