import javax.inject.Inject
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.gradle.process.ExecOperations

plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
}

abstract class BuildSingBox @Inject constructor(
    private val execOperations: ExecOperations,
) : DefaultTask() {
    @get:InputDirectory
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val sourceDirectory: DirectoryProperty

    @get:Input
    abstract val ndkHome: Property<String>

    @get:Input
    abstract val androidAbis: Property<String>

    @get:OutputDirectory
    abstract val outputDirectory: DirectoryProperty

    @TaskAction
    fun build() {
        execOperations.exec {
            commandLine("bash", sourceDirectory.file("build.sh").get().asFile, "android", outputDirectory.get().asFile)
            if (ndkHome.get().isNotEmpty()) environment("NDK_HOME", ndkHome.get())
            if (androidAbis.get().isNotEmpty()) environment("SINGBOX_ANDROID_ABIS", androidAbis.get())
        }
    }
}

android {
    namespace = "com.ldjx.accountmanager.session"
    compileSdk = 36

    defaultConfig {
        minSdk = 24
        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

}

androidComponents.onVariants { variant ->
    val task = tasks.register<BuildSingBox>("build${variant.name.replaceFirstChar { it.uppercaseChar() }}SingBox") {
        sourceDirectory.set(layout.projectDirectory.dir("../../../mobile-sing-box"))
        ndkHome.set(providers.environmentVariable("NDK_HOME").orElse(
            providers.environmentVariable("ANDROID_NDK_HOME"),
        ).orElse(providers.environmentVariable("ANDROID_NDK_ROOT")).orElse(""))
        androidAbis.set(providers.environmentVariable("SINGBOX_ANDROID_ABIS").orElse(""))
    }
    variant.sources.jniLibs?.addGeneratedSourceDirectory(task, BuildSingBox::outputDirectory)
}

kotlin {
    compilerOptions {
        jvmTarget = JvmTarget.JVM_17
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.activity:activity-ktx:1.9.3")
    implementation("androidx.browser:browser:1.8.0")
    implementation("androidx.webkit:webkit:1.18.0")
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
    implementation(project(":tauri-android"))
}
