// The PocketPAM phone app (docs/protocol_v2.md, ADR 0006): pairs with one
// computer, keeps a Noise session with its daemon over Bluetooth LE, Wi-Fi, or
// Tailscale, and approves sudo requests with a per-request tap inside a
// fingerprint-unlocked session.

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "dev.pocketpam.app"
    compileSdk = 37

    defaultConfig {
        applicationId = "dev.pocketpam.app"
        minSdk = 34
        targetSdk = 36
        versionCode = 1
        versionName = "0.1-v2"
    }

    // Optional release signing via Gradle properties or environment variables;
    // never commit keystores or passwords. When unset, assembleRelease builds an
    // unsigned APK while debug stays default-signed.
    val releaseStorePath = providers.gradleProperty("releaseStoreFile")
        .orElse(providers.environmentVariable("POCKETPAM_RELEASE_STORE_FILE"))
        .orNull
    val releaseStorePassword = providers.gradleProperty("releaseStorePassword")
        .orElse(providers.environmentVariable("POCKETPAM_RELEASE_STORE_PASSWORD"))
        .orNull
    val releaseKeyAlias = providers.gradleProperty("releaseKeyAlias")
        .orElse(providers.environmentVariable("POCKETPAM_RELEASE_KEY_ALIAS"))
        .orNull
    val releaseKeyPassword = providers.gradleProperty("releaseKeyPassword")
        .orElse(providers.environmentVariable("POCKETPAM_RELEASE_KEY_PASSWORD"))
        .orNull
    val hasReleaseSigning = !releaseStorePath.isNullOrBlank() &&
        !releaseStorePassword.isNullOrBlank() &&
        !releaseKeyAlias.isNullOrBlank() &&
        !releaseKeyPassword.isNullOrBlank()

    if (hasReleaseSigning) {
        signingConfigs {
            create("release") {
                storeFile = file(requireNotNull(releaseStorePath))
                storePassword = releaseStorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }

    buildTypes {
        getByName("debug") {
            // `-PappIdSuffix=.lab` builds a second copy, `dev.pocketpam.app.lab`, with its own storage
            // and keys: pairing can be tried on a phone that is already paired without touching that
            // pairing. Install it beside the real app and remove it afterwards. Unset: no change.
            providers.gradleProperty("appIdSuffix").orNull?.let { applicationIdSuffix = it }
        }
        getByName("release") {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            if (hasReleaseSigning) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    buildFeatures {
        compose = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation(project(":core"))
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.biometric)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.fragment.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.camera.camera2)
    implementation(libs.androidx.camera.lifecycle)
    implementation(libs.androidx.camera.view)
    implementation(libs.zxing.core)

    testImplementation(libs.junit)
}
