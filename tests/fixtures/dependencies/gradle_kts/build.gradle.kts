val ktorVersion = "2.3.6"

dependencies {
    implementation("io.ktor:ktor-server-core:$ktorVersion")
    testImplementation("org.jetbrains.kotlin:kotlin-test:1.9.20")
    implementation(libs.some.catalog)
}
