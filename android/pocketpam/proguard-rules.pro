# ProGuard / R8 rules for PocketPAM (:pocketpam)

# Preserve PhoneEnrollmentState enum constants serialized by name into enrollment.bin.
-keep enum dev.pocketpam.core.PhoneEnrollmentState { *; }

# Preserve java-noise classes and JCA SPI subclasses (BLAKE2s MessageDigest / HMAC).
-keep class com.eatthepath.noise.** { *; }

# jsr305 annotations referenced by java-noise are compileOnly.
-dontwarn javax.annotation.**
