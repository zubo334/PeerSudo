plugins {
    id("org.jetbrains.kotlin.multiplatform")
    id("com.android.kotlin.multiplatform.library")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.kotlin.plugin.serialization")
    id("org.jetbrains.compose")
}

kotlin {
    android {
        namespace = "dev.peersudo.approver.shared"
        compileSdk {
            version = release(37) { minorApiLevel = 2 }
        }
        minSdk = 30
        withHostTest {}
        // res/font: the bundled fonts, which the iOS app copies too.
        androidResources { enable = true }
    }

    listOf(iosArm64(), iosSimulatorArm64()).forEach {
        it.binaries.framework {
            baseName = "Shared"
            isStatic = true
        }
    }

    sourceSets {
        commonMain.dependencies {
            implementation("org.jetbrains.compose.runtime:runtime:1.13.0")
            implementation("org.jetbrains.compose.foundation:foundation:1.13.0")
            implementation("org.jetbrains.compose.ui:ui:1.13.0")
            implementation("org.jetbrains.compose.material3:material3:1.13.0")
            implementation("org.jetbrains.androidx.navigationevent:navigationevent-compose:1.1.0")
            implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.11.0")
            implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.13.0")
            implementation("io.ktor:ktor-client-core:3.6.2")
            implementation("io.ktor:ktor-client-content-negotiation:3.6.2")
            implementation("io.ktor:ktor-serialization-kotlinx-json:3.6.2")
            implementation("dev.whyoleg.cryptography:cryptography-core:0.6.0")
            implementation("dev.whyoleg.cryptography:cryptography-provider-optimal:0.6.0")
            implementation("com.russhwolf:multiplatform-settings-no-arg:1.3.0")
        }
        androidMain.dependencies {
            implementation("io.ktor:ktor-client-okhttp:3.6.2")
            implementation("androidx.biometric:biometric:1.4.0")
        }
        iosMain.dependencies {
            implementation("io.ktor:ktor-client-darwin:3.6.2")
        }
        commonTest.dependencies {
            implementation(kotlin("test"))
        }
    }
}

// The Rust-made test vectors become a Kotlin constant, so the same tests run on Android and iOS.
val vectorsDir = layout.buildDirectory.dir("generated/vectors")
val generateVectors = tasks.register("generateVectors") {
    val input = rootProject.file("../../specs/test-vectors/v1.json")
    inputs.file(input)
    outputs.dir(vectorsDir)
    doLast {
        val out = vectorsDir.get().file("dev/peersudo/approver/Vectors.kt").asFile
        out.parentFile.mkdirs()
        out.writeText("package dev.peersudo.approver\n\nconst val VECTORS_JSON = \"\"\"\n${input.readText()}\"\"\"\n")
    }
}
kotlin.sourceSets.commonTest {
    kotlin.srcDir(generateVectors)
}
// Lint reads the test source directories without going through srcDir's task dependency.
tasks.matching { it.name.endsWith("LintModel") || it.name.startsWith("lintAnalyze") }.configureEach {
    dependsOn(generateVectors)
}
