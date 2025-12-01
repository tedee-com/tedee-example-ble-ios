import WidgetKit
import SwiftUI

struct LockEntry: TimelineEntry {
    let date: Date
    let statusText: String
}

struct Provider: TimelineProvider {
    func placeholder(in context: Context) -> LockEntry {
        LockEntry(date: Date(), statusText: "—")
    }

    func getSnapshot(in context: Context, completion: @escaping (LockEntry) -> Void) {
        let entry = LockEntry(date: Date(), statusText: "—")
        completion(entry)
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<LockEntry>) -> Void) {
        // Simple timeline: refresh every 15 minutes. The real state should be fetched from the app (App Group) or network.
        let entry = LockEntry(date: Date(), statusText: "PORTONE")
        let timeline = Timeline(entries: [entry], policy: .after(Date().addingTimeInterval(60 * 15)))
        completion(timeline)
    }
}

struct LockWidgetEntryView : View {
    var entry: Provider.Entry

    var body: some View {
        ZStack {
            Color(.systemBackground)
            VStack(alignment: .leading) {
                Text("PORTONE")
                    .font(.headline)
                    .foregroundColor(.primary)
                Spacer()
                // On tap we write the pending command then open the app URL to wake it.
                Button(action: {
                    WidgetCommandManager.writeToggleCommand(lockId: nil)
                    if let url = URL(string: "polanza.tedee.example://handleWidgetCommand") {
                        WidgetCenter.shared.reloadAllTimelines()
                        #if os(iOS)
                        // Widgets cannot call openURL directly; using Link is the static approach.
                        #endif
                    }
                }) {
                    HStack {
                        Text("Apri / Chiudi")
                            .font(.subheadline)
                        Spacer()
                        Image(systemName: "lock.open.fill")
                            .font(.title)
                    }
                    .padding(12)
                    .background(Color.blue.opacity(0.12))
                    .cornerRadius(12)
                }
                .buttonStyle(PlainButtonStyle())
            }
            .padding()
        }
    }
}

@main
struct LockWidget: Widget {
    let kind: String = "LockWidget"

    var body: some WidgetConfiguration {
        StaticConfiguration(kind: kind, provider: Provider()) { entry in
            LockWidgetEntryView(entry: entry)
        }
        .supportedFamilies([.systemSmall, .systemMedium])
        .configurationDisplayName("Portone")
        .description("Tocca per aprire/chiudere il portone. L'app gestisce il toggle via BLE.")
    }
}