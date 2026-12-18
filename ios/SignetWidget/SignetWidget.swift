import SwiftUI
import WidgetKit

/// Home-screen widget. WidgetKit renders from a timeline, so the provider
/// precomputes one entry per code period for the next 30 minutes, and the
/// countdown uses Text(timerInterval:), which the system animates. Codes are
/// marked privacySensitive, so they're redacted while the device is locked.
struct CodesEntry: TimelineEntry {
    let date: Date
    let rows: [(WidgetAccount, String)]
    let expires: Date
}

struct CodesProvider: TimelineProvider {
    func placeholder(in context: Context) -> CodesEntry {
        CodesEntry(date: .now, rows: [], expires: .now.addingTimeInterval(30))
    }

    func getSnapshot(in context: Context, completion: @escaping (CodesEntry) -> Void) {
        completion(entry(at: .now, accounts: Array(WidgetVault.load().prefix(4))))
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<CodesEntry>) -> Void) {
        let accounts = Array(WidgetVault.load().prefix(4))
        var entries: [CodesEntry] = []
        var t = Date.now
        let horizon = t.addingTimeInterval(30 * 60)
        while t < horizon {
            let e = entry(at: t, accounts: accounts)
            entries.append(e)
            t = e.expires
            if accounts.isEmpty { break }
        }
        completion(Timeline(entries: entries, policy: .atEnd))
    }

    private func entry(at date: Date, accounts: [WidgetAccount]) -> CodesEntry {
        let now = date.timeIntervalSince1970
        let expires = accounts.map { a -> TimeInterval in
            let p = Double(a.period)
            return (floor(now / p) + 1) * p
        }.min() ?? now + 30
        return CodesEntry(date: date, rows: accounts.map { ($0, Totp.code(for: $0, at: date)) }, expires: Date(timeIntervalSince1970: expires))
    }
}

struct CodesWidgetView: View {
    let entry: CodesEntry

    private func format(_ c: String) -> String {
        switch c.count {
        case 6: return "\(c.prefix(3)) \(c.suffix(3))"
        case 8: return "\(c.prefix(4)) \(c.suffix(4))"
        default: return c
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Signet").font(.footnote.weight(.semibold))
                Spacer()
                if !entry.rows.isEmpty {
                    Text(timerInterval: entry.date...entry.expires, countsDown: true)
                        .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                        .multilineTextAlignment(.trailing).frame(width: 44)
                }
            }
            if entry.rows.isEmpty {
                Text("Choose accounts in Signet, Settings, Home screen.").font(.footnote).foregroundStyle(.secondary)
            }
            ForEach(entry.rows, id: \.0.id) { account, code in
                HStack {
                    Text(account.label).font(.footnote).foregroundStyle(.secondary).lineLimit(1)
                    Spacer(minLength: 8)
                    Text(format(code)).font(.system(.body, design: .monospaced).weight(.semibold)).privacySensitive()
                }
            }
            Spacer(minLength: 0)
        }
        .containerBackground(.background, for: .widget)
    }
}

@main
struct SignetWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "SignetCodes", provider: CodesProvider()) { entry in
            CodesWidgetView(entry: entry)
        }
        .configurationDisplayName("Codes")
        .description("Two-factor codes for the accounts you choose in Signet.")
        .supportedFamilies([.systemSmall, .systemMedium])
    }
}
