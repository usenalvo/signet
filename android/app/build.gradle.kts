plugins {
    id("com.android.application")
}

android {
    namespace = "com.usenalvo.signet"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.usenalvo.signet"
        minSdk = 28
        targetSdk = 36
        versionCode = 2
        versionName = "1.1.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

// The web app is the UI. Copy ../../web into the APK's assets on every build.
val syncWebAssets by tasks.registering(Sync::class) {
    from(rootProject.file("../web"))
    into(layout.projectDirectory.dir("src/main/assets/web"))
}
tasks.named("preBuild") { dependsOn(syncWebAssets) }

dependencies {
    implementation("androidx.webkit:webkit:1.18.0")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20261213") // real org.json for JVM unit tests
}
