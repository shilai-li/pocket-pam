// The phone's protocol v2 core (docs/protocol_v2.md): wire encoding, the Noise
// channel on java-noise, and the enrollment, request, connection, and listener
// state machines. No UI and no I/O; used by the PocketPAM app (:pocketpam).
// Unit tests run on the JVM against tests/vectors.

plugins {
    alias(libs.plugins.android.library)
}

// java-noise (MIT) at the commit measured for A3, fetched by
// android/fetch_java_noise.sh; not committed.
val javaNoiseSrc = rootProject.layout.projectDirectory.dir("third_party/java-noise/src/main/java")

android {
    namespace = "dev.pocketpam.core"
    compileSdk = 37

    defaultConfig {
        // java-noise uses HexFormat and Stream.toList (API 34).
        minSdk = 34
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    sourceSets {
        getByName("main") {
            java.directories.add(javaNoiseSrc.asFile.path)
        }
    }
}

dependencies {
    compileOnly(libs.jsr305)
    testImplementation(libs.junit)
    testImplementation(libs.org.json)
}

tasks.matching { it.name.startsWith("compile") && it.name.endsWith("JavaWithJavac") }.configureEach {
    doFirst {
        check(javaNoiseSrc.asFile.isDirectory) { "java-noise is missing: run android/fetch_java_noise.sh first" }
    }
}
