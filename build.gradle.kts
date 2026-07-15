plugins {
    java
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
}

java {
    // Burp runs on Java 17+ (current builds bundle 21). 17 is a safe target.
    toolchain {
        languageVersion = JavaLanguageVersion.of(17)
    }
}

// `./gradlew jar` produces build/libs/cleartext-flagger.jar
tasks.jar {
    archiveBaseName.set("cleartext-flagger")
}
