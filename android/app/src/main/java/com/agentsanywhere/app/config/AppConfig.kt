package com.agentsanywhere.app.config

import com.agentsanywhere.app.BuildConfig
import com.agentsanywhere.app.api.normalizeServerOrigin

object AppConfig {
    // No server address ships with the build. Debug builds can override the
    // backend in android/local.properties; an empty value means the login screen
    // asks for the address instead of offering an official one.
    val OFFICIAL_SERVER_URL: String = BuildConfig.OFFICIAL_SERVER_URL
    // Where a deployment publishes its installers. Both are empty by default so
    // the app never points at a vendor site; an empty value hides the entry.
    val DESKTOP_DOWNLOAD_URL: String = BuildConfig.DESKTOP_DOWNLOAD_URL
    // The deployment's APK address for in-app updates; empty disables updates.
    val UPDATE_DOWNLOAD_URL: String = BuildConfig.ANDROID_UPDATE_DOWNLOAD_URL

    fun isOfficialServer(serverUrl: String): Boolean {
        val officialOrigin = normalizeServerOrigin(OFFICIAL_SERVER_URL) ?: return false
        return normalizeServerOrigin(serverUrl) == officialOrigin
    }
}
