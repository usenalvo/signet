import CryptoKit
import Foundation

/// RFC 6238 TOTP and Steam Guard codes. Mirrors web/core/otp.js.
enum Totp {
    private static let steamAlphabet = Array("23456789BCDFGHJKMNPQRTVWXY")

    static func base32Decode(_ input: String) -> Data? {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        var buffer = 0, bits = 0
        var out = Data()
        for ch in input.uppercased() where ch != " " && ch != "-" && ch != "=" {
            guard let v = alphabet.firstIndex(of: ch) else { return nil }
            buffer = (buffer << 5) | v
            bits += 5
            if bits >= 8 {
                out.append(UInt8((buffer >> (bits - 8)) & 0xff))
                bits -= 8
            }
        }
        return out
    }

    private static func hmac(_ algorithm: String, key: Data, counter: UInt64) -> [UInt8] {
        let msg = withUnsafeBytes(of: counter.bigEndian) { Data($0) }
        let k = SymmetricKey(data: key)
        switch algorithm.uppercased() {
        case "SHA256": return Array(HMAC<SHA256>.authenticationCode(for: msg, using: k))
        case "SHA512": return Array(HMAC<SHA512>.authenticationCode(for: msg, using: k))
        default: return Array(HMAC<Insecure.SHA1>.authenticationCode(for: msg, using: k))
        }
    }

    private static func truncate(_ h: [UInt8]) -> UInt32 {
        let o = Int(h[h.count - 1] & 0x0f)
        return (UInt32(h[o] & 0x7f) << 24) | (UInt32(h[o + 1]) << 16) | (UInt32(h[o + 2]) << 8) | UInt32(h[o + 3])
    }

    static func totp(_ key: Data, at date: Date, algorithm: String = "SHA1", digits: Int = 6, period: Int = 30) -> String {
        let counter = UInt64(floor(date.timeIntervalSince1970 / Double(period)))
        var mod: UInt32 = 1
        for _ in 0..<min(digits, 9) { mod *= 10 }
        let s = String(truncate(hmac(algorithm, key: key, counter: counter)) % mod)
        return String(repeating: "0", count: max(0, digits - s.count)) + s
    }

    static func steam(_ key: Data, at date: Date) -> String {
        var v = Int(truncate(hmac("SHA1", key: key, counter: UInt64(floor(date.timeIntervalSince1970 / 30)))))
        var out = ""
        for _ in 0..<5 {
            out.append(steamAlphabet[v % steamAlphabet.count])
            v /= steamAlphabet.count
        }
        return out
    }

    static func code(for a: WidgetAccount, at date: Date) -> String {
        guard let key = base32Decode(a.secret) else { return "------" }
        return a.type == "steam" ? steam(key, at: date) : totp(key, at: date, algorithm: a.algorithm, digits: a.digits, period: a.period)
    }
}
