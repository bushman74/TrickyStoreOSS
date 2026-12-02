/*
 * Copyright 2026 Dakkshesh <beakthoven@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS

import io.github.beakthoven.TrickyStoreOSS.logging.Logger
import java.io.File
import java.io.FileInputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest

/**
 * Reads the top-level Android Verified Boot metadata without touching the running system.
 *
 * Samsung bootloaders do not publish ro.boot.vbmeta.public_key_digest, while the KeyMint TA
 * still expects the AVB public key digest when it builds a hardware attestation. The value is
 * present in the vbmeta partition; this reader recovers it so the generator does not have to
 * substitute a random key.
 */
internal object AvbUtils {
    private const val HEADER_SIZE = 256
    private const val MAX_AUTH_SIZE = 16L * 1024 * 1024
    private const val MAX_AUX_SIZE = 16L * 1024 * 1024
    private const val MAX_PUBLIC_KEY_SIZE = 1024L * 1024

    data class Info(
        /** SHA-256 of the AVB public key blob, the value KeyMint reports as verifiedBootKey. */
        val publicKeyDigest: ByteArray,
        /** SHA-256 of the vbmeta struct (header + authentication + auxiliary data). */
        val vbmetaDigest: ByteArray,
    )

    fun read(): Info? {
        val partition =
            listOf(
                File("/dev/block/by-name/vbmeta"),
                File("/dev/block/by-name/vbmeta_system"),
            ).firstOrNull { it.exists() } ?: return null

        return runCatching {
                FileInputStream(partition).use { input ->
                    val header = ByteArray(HEADER_SIZE)
                    if (!input.readFully(header)) return@use null
                    if (!header.copyOfRange(0, 4).contentEquals("AVB0".toByteArray(Charsets.US_ASCII))) {
                        Logger.w("vbmeta: AVB0 magic missing")
                        return@use null
                    }

                    val authSize = header.longAt(12)
                    val auxSize = header.longAt(20)
                    val publicKeyOffset = header.longAt(64)
                    val publicKeySize = header.longAt(72)
                    if (authSize !in 0..MAX_AUTH_SIZE || auxSize !in 0..MAX_AUX_SIZE) {
                        Logger.w("vbmeta: implausible block sizes auth=$authSize aux=$auxSize")
                        return@use null
                    }
                    if (publicKeySize !in 1..MAX_PUBLIC_KEY_SIZE) {
                        Logger.w("vbmeta: implausible public key size $publicKeySize")
                        return@use null
                    }

                    val totalSize = HEADER_SIZE + authSize + auxSize
                    if (totalSize > Int.MAX_VALUE) return@use null
                    val image = ByteArray(totalSize.toInt())
                    if (!input.readFully(image)) return@use null

                    val auxiliaryStart = HEADER_SIZE + authSize
                    val publicKeyStart = auxiliaryStart + publicKeyOffset
                    val publicKeyEnd = publicKeyStart + publicKeySize
                    if (publicKeyOffset < 0 || publicKeyStart < auxiliaryStart || publicKeyEnd > image.size) {
                        Logger.w("vbmeta: public key outside the auxiliary block")
                        return@use null
                    }

                    val publicKey = image.copyOfRange(publicKeyStart.toInt(), publicKeyEnd.toInt())
                    val publicKeyDigest = MessageDigest.getInstance("SHA-256").digest(publicKey)
                    val vbmetaDigest = MessageDigest.getInstance("SHA-256").digest(image)
                    Logger.i(
                        "vbmeta: resolved public key digest ${publicKeyDigest.toHex().take(16)}… " +
                            "and vbmeta digest ${vbmetaDigest.toHex().take(16)}… from ${partition.name}"
                    )
                    Info(publicKeyDigest, vbmetaDigest)
                }
            }
            .onFailure { Logger.w("vbmeta: failed to read ${partition.absolutePath}: ${it.message}") }
            .getOrNull()
    }

    private fun FileInputStream.readFully(buffer: ByteArray): Boolean {
        var offset = 0
        while (offset < buffer.size) {
            val count = read(buffer, offset, buffer.size - offset)
            if (count < 0) return false
            offset += count
        }
        return true
    }

    private fun ByteArray.longAt(offset: Int): Long =
        ByteBuffer.wrap(this, offset, 8).order(ByteOrder.BIG_ENDIAN).long
}
