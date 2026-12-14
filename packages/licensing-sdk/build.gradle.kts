// Android library module for the Bastion licensing SDK.
// Consumed via Maven publication as dev.bastion:licensing-sdk.
plugins {
    id("com.android.library") version "8.4.0"
    id("org.jetbrains.kotlin.android") version "1.9.24"
    id("maven-publish")
}

android {
    namespace = "dev.bastion.licensing"
    compileSdk = 34

    defaultConfig {
        minSdk = 28 // Ed25519 via the platform provider
        consumerProguardFiles("consumer-rules.pro")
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
    kotlinOptions { jvmTarget = "17" }
}

dependencies {
    implementation("androidx.annotation:annotation:1.8.0")
    testImplementation("junit:junit:4.13.2")
}

publishing {
    publications {
        register<MavenPublication>("release") {
            groupId = "dev.bastion"
            artifactId = "licensing-sdk"
            version = "0.1.0"
            afterEvaluate { from(components["release"]) }
        }
    }
}
