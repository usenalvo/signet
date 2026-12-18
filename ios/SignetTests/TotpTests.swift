import XCTest

final class TotpTests: XCTestCase {
    // RFC 6238 Appendix B (SHA-1, 8 digits)
    func testRfc6238Sha1() {
        let key = Data("12345678901234567890".utf8)
        for (t, want) in [(59.0, "94287082"), (1111111109, "07081804"), (1234567890, "89005924"), (20000000000, "65353130")] {
            XCTAssertEqual(Totp.totp(key, at: Date(timeIntervalSince1970: t), digits: 8), want)
        }
    }

    func testRfc6238Sha256And512() {
        let k32 = Data("12345678901234567890123456789012".utf8)
        let k64 = Data("1234567890123456789012345678901234567890123456789012345678901234".utf8)
        XCTAssertEqual(Totp.totp(k32, at: Date(timeIntervalSince1970: 59), algorithm: "SHA256", digits: 8), "46119246")
        XCTAssertEqual(Totp.totp(k64, at: Date(timeIntervalSince1970: 59), algorithm: "SHA512", digits: 8), "90693936")
    }

    // Steam Guard, vectors from KeePassXC's TestTotp.cpp
    func testSteam() {
        let key = Totp.base32Decode("63BEDWCQZKTQWPESARIERL5DTTQFCJTK")!
        XCTAssertEqual(Totp.steam(key, at: Date(timeIntervalSince1970: 1511200518)), "FR8RV")
        XCTAssertEqual(Totp.steam(key, at: Date(timeIntervalSince1970: 1511200714)), "9P3VP")
    }

    func testWidgetJsonKeepsSupportedTypes() {
        let json = #"[{"id":"a","type":"totp","issuer":"GitHub","account":"me","secret":"JBSWY3DPEHPK3PXP","algorithm":"SHA1","digits":6,"period":30},{"id":"b","type":"hotp","issuer":"VPN","account":"","secret":"JBSWY3DPEHPK3PXP","algorithm":"SHA1","digits":6,"period":30}]"#
        XCTAssertEqual(WidgetVault.parse(json).map(\.id), ["a"])
    }
}
