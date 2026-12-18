import java.util.Base64



plugins {

    id("com.android.application")

    id("org.jetbrains.kotlin.android")

}



android {

    namespace = "com.alfidelfi.mumbai"

    compileSdk = 35



    defaultConfig {

        applicationId = "com.alfidelfi.mumbai"

        minSdk = 26

        targetSdk = 35

        versionCode = 1

        versionName = "1.0.0"

    }



    signingConfigs {

        create("release") {

            val keystoreBase64 = System.getenv("ANDROID_KEYSTORE_BASE64")

            if (!keystoreBase64.isNullOrBlank()) {

                val ksFile = File(rootProject.buildDir, "release.keystore")

                ksFile.parentFile.mkdirs()

                ksFile.writeBytes(Base64.getDecoder().decode(keystoreBase64))

                storeFile = ksFile

                storePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD") ?: ""

                keyAlias = System.getenv("ANDROID_KEY_ALIAS") ?: ""

                keyPassword = System.getenv("ANDROID_KEY_PASSWORD") ?: ""

            }

        }

    }



    buildTypes {

        release {

            val hasSigning = !System.getenv("ANDROID_KEYSTORE_BASE64").isNullOrBlank()

            if (hasSigning) {

                signingConfig = signingConfigs.getByName("release")

            }

            isMinifyEnabled = true

            isShrinkResources = true

            proguardFiles(

                getDefaultProguardFile("proguard-android-optimize.txt"),

                "proguard-rules.pro"

            )

        }

    }



    compileOptions {

        sourceCompatibility = JavaVersion.VERSION_17

        targetCompatibility = JavaVersion.VERSION_17

    }

    kotlinOptions {

        jvmTarget = "17"

    }

    androidResources {

        noCompress += listOf("dat")

    }

}



dependencies {

    implementation("androidx.core:core-ktx:1.15.0")

    implementation("androidx.appcompat:appcompat:1.7.0")

    implementation("com.google.android.material:material:1.12.0")

    implementation("androidx.webkit:webkit:1.12.1")

}
