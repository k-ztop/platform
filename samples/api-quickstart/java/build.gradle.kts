// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Purpose: Gradle build for the Java K-ZTOP API quickstart sample (JDK only, Java 17 or later).
// The K-ZTOP Java PEP SDK (runtime/pepsdk/java) is compiled in from source for the --sdk variant.
//
//   gradle -q run                     steps 1-5
//   gradle -q run --args="--sdk"      decisions through the PEP SDK
//   gradle -q run --args="--cleanup"  take the sample policy out again

plugins {
    application
}

group = "kr.ztop.samples"
version = "0.9.0-dev"

// PEP SDK sources in this repository (no published artifact needed)
val pepsdk = layout.projectDirectory.dir("../../../runtime/pepsdk/java/src/main/java")

sourceSets {
    main {
        java.srcDir(pepsdk)
    }
}

tasks.withType<JavaCompile>().configureEach {
    options.release = 17
    options.encoding = "UTF-8"
    options.compilerArgs.add("-Xlint:all")
}

application {
    mainClass = "kr.ztop.samples.quickstart.Quickstart"
}

tasks.named<JavaExec>("run") {
    // the sample folder (policy/, requests/, expected.tsv) is the parent of this one
    workingDir = layout.projectDirectory.asFile
    standardInput = System.`in`
}
