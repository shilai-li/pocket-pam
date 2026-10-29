pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "pocket_pam_android"
// The protocol v2 core, shared by the apps.
include(":core")
// The PocketPAM app (dev.pocketpam.app).
include(":pocketpam")
