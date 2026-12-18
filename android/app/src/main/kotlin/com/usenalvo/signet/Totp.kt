package com.usenalvo.signet

import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** RFC 6238 TOTP and Steam Guard codes for the widget. Mirrors web/core/otp.js. */
object Totp {
    private const val STEAM_ALPHABET = "23456789BCDFGHJKMNPQRTVWXY"

    fun base32Decode(input: String): ByteArray {
        val clean = input.uppercase().filter { it != ' ' && it != '-' && it != '=' }
        val out = java.io.ByteArrayOutputStream()
        var buffer = 0
        var bits = 0
        for (c in clean) {
            val v = when (c) {
                in 'A'..'Z' -> c - 'A'
                in '2'..'7' -> c - '2' + 26
                else -> throw IllegalArgumentException("Invalid base32 character")
            }
            buffer = (buffer shl 5) or v
            bits += 5
            if (bits >= 8) {
                out.write((buffer shr (bits - 8)) and 0xff)
                bits -= 8
            }
        }
        return out.toByteArray()
    }

    private fun hmac(algorithm: String, key: ByteArray, counter: Long): ByteArray {
        val name = when (algorithm.uppercase()) {
            "SHA256" -> "HmacSHA256"
            "SHA512" -> "HmacSHA512"
            else -> "HmacSHA1"
        }
        val msg = ByteArray(8) { i -> (counter ushr (8 * (7 - i))).toByte() }
        return Mac.getInstance(name).run {
            init(SecretKeySpec(key, name))
            doFinal(msg)
        }
    }

    private fun truncate(h: ByteArray): Int {
        val o = h[h.size - 1].toInt() and 0x0f
        return ((h[o].toInt() and 0x7f) shl 24) or
            ((h[o + 1].toInt() and 0xff) shl 16) or
            ((h[o + 2].toInt() and 0xff) shl 8) or
            (h[o + 3].toInt() and 0xff)
    }

    fun totp(secret: ByteArray, timeMs: Long, algorithm: String = "SHA1", digits: Int = 6, period: Int = 30): String {
        val bin = truncate(hmac(algorithm, secret, Math.floorDiv(timeMs / 1000, period.toLong())))
        var mod = 1L
        repeat(digits) { mod *= 10 }
        return (bin % mod).toString().padStart(digits, '0')
    }

    fun steam(secret: ByteArray, timeMs: Long): String {
        var v = truncate(hmac("SHA1", secret, Math.floorDiv(timeMs / 1000, 30L)))
        val sb = StringBuilder()
        repeat(5) {
            sb.append(STEAM_ALPHABET[v % STEAM_ALPHABET.length])
            v /= STEAM_ALPHABET.length
        }
        return sb.toString()
    }

    fun code(a: WidgetAccount, timeMs: Long): String {
        val key = base32Decode(a.secret)
        return if (a.type == "steam") steam(key, timeMs) else totp(key, timeMs, a.algorithm, a.digits, a.period)
    }
}
