package com.usenalvo.signet

import org.junit.Assert.assertEquals
import org.junit.Test

class TotpTest {
    private val seed20 = "12345678901234567890".toByteArray()
    private val seed32 = "12345678901234567890123456789012".toByteArray()
    private val seed64 = "1234567890123456789012345678901234567890123456789012345678901234".toByteArray()

    // RFC 6238 Appendix B
    @Test fun rfc6238() {
        val cases = listOf(
            Triple(59L, "SHA1", "94287082"), Triple(59L, "SHA256", "46119246"), Triple(59L, "SHA512", "90693936"),
            Triple(1111111109L, "SHA1", "07081804"), Triple(1111111109L, "SHA256", "68084774"), Triple(1111111109L, "SHA512", "25091201"),
            Triple(1234567890L, "SHA1", "89005924"), Triple(1234567890L, "SHA256", "91819424"), Triple(1234567890L, "SHA512", "93441116"),
            Triple(20000000000L, "SHA1", "65353130"), Triple(20000000000L, "SHA256", "77737706"), Triple(20000000000L, "SHA512", "47863826"),
        )
        for ((t, alg, want) in cases) {
            val seed = when (alg) { "SHA256" -> seed32; "SHA512" -> seed64; else -> seed20 }
            assertEquals("$alg at $t", want, Totp.totp(seed, t * 1000, alg, 8, 30))
        }
    }

    // Steam Guard, vectors from KeePassXC's TestTotp.cpp
    @Test fun steam() {
        val key = Totp.base32Decode("63BEDWCQZKTQWPESARIERL5DTTQFCJTK")
        assertEquals("FR8RV", Totp.steam(key, 1511200518_000L))
        assertEquals("9P3VP", Totp.steam(key, 1511200714_000L))
    }

    @Test fun base32() {
        assertEquals("foobar", String(Totp.base32Decode("MZXW6YTBOI======")))
        assertEquals("foobar", String(Totp.base32Decode("mzxw 6ytb oi")))
    }

    @Test fun widgetJsonKeepsOnlySupportedTypes() {
        val json = """[{"id":"a","type":"totp","issuer":"GitHub","account":"me","secret":"JBSWY3DPEHPK3PXP","algorithm":"SHA1","digits":6,"period":30},
            {"id":"b","type":"hotp","issuer":"VPN","account":"","secret":"JBSWY3DPEHPK3PXP"}]"""
        val parsed = WidgetStore.parse(json)
        assertEquals(1, parsed.size)
        assertEquals("GitHub", parsed[0].label)
    }
}
