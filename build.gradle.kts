plugins {
    java
    id("com.github.johnrengelman.shadow") version "8.1.1"
}

repositories {
    mavenCentral()
}

dependencies {
    // Montoya is PROVIDED by Burp at runtime, so we only compile against it
    // (compileOnly) — we do NOT bundle it into our jar.
    // Check Maven Central for the latest version:
    //   https://central.sonatype.com/artifact/net.portswigger.burp.extensions/montoya-api
    compileOnly("net.portswigger.burp.extensions:montoya-api:2026.7")

    // Anthropic SDK is NOT provided by Burp, so (unlike Montoya) this must be
    // bundled into the extension jar — see the shadowJar config below.
    // Check Maven Central for the latest version:
    //   https://central.sonatype.com/artifact/com.anthropic/anthropic-java
    implementation("com.anthropic:anthropic-java:2.34.0")
}

java {
    // Burp runs on Java 17+ (current builds bundle 21). 17 is a safe target.
    toolchain {
        languageVersion = JavaLanguageVersion.of(17)
    }
}

// `./gradlew jar` still produces a jar, but it WON'T contain the Anthropic SDK
// (only `implementation` deps are bundled by shadowJar, not the plain jar task).
tasks.jar {
    archiveBaseName.set("traffic-flagger")
}

// `./gradlew shadowJar` produces build/libs/traffic-flagger.jar with the
// Anthropic SDK (and its transitive deps: OkHttp, Jackson, etc.) bundled in.
// This is the jar to load into Burp — the plain `jar` task will fail at
// runtime with ClassNotFoundException the moment Claude-related code runs.
tasks.shadowJar {
    archiveBaseName.set("traffic-flagger")
    archiveClassifier.set("")
}
