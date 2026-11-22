// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-19
// Purpose: Gradle build for the dependency-free Java PEP SDK and its self test task.

// PEP SDK for Java: no dependencies, Java 17 bytecode (applications on older LTS runtimes).
// Build: gradle build   Tests: gradle selfTest (plain JDK, no test framework)
plugins {
    `java-library`
}

group = "kr.ztop"
version = "0.9.0-dev"

java {
    withSourcesJar()
}

tasks.withType<JavaCompile>().configureEach {
    options.release = 17
    options.compilerArgs.addAll(listOf("-Xlint:all", "-Werror"))
}

val selfTest by tasks.registering(JavaExec::class) {
    description = "Runs SdkTest against a fake PDP."
    classpath = sourceSets["test"].runtimeClasspath
    mainClass = "kr.ztop.pepsdk.SdkTest"
}
tasks.test { enabled = false } // SdkTest is a plain main, run by selfTest
tasks.named("check") { dependsOn(selfTest) }
