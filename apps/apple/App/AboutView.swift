import SwiftUI

enum AppInfo {
    static let copyright = "© 2026 Moritz Walter"
    static let source = URL(string: "https://github.com/Nevercold/vault")!
    static let serverUpdate = URL(string: "https://github.com/Nevercold/vault/blob/main/server/README.md#updating")!
    static let legalNotice = URL(string: "https://wltr.digital/de/rechtliches/impressum")!
    static let support = URL(string: "mailto:moritz@wltr.digital?subject=Clam")!

    static var version: String {
        let info = Bundle.main.infoDictionary
        let version = info?["CFBundleShortVersionString"] as? String ?? "–"
        let build = info?["CFBundleVersion"] as? String ?? "–"
        return "\(version) (\(build))"
    }
}

/// The licenses of the packages in the core library, see
/// `scripts/acknowledgements.swift`.
struct Acknowledgements: Decodable {
    struct Package: Decodable, Identifiable {
        let name: String
        let version: String
        let license: String
        let url: String?
        /// Positions in `texts`, because many packages have the same.
        let texts: [Int]

        var id: String { "\(name) \(version)" }
    }

    let packages: [Package]
    let texts: [String]

    static func load() -> Acknowledgements {
        let url = Bundle.main.url(forResource: "Acknowledgements", withExtension: "json")
        let data = url.flatMap { try? Data(contentsOf: $0) }
        return data.flatMap { try? JSONDecoder().decode(Acknowledgements.self, from: $0) }
            ?? Acknowledgements(packages: [], texts: [])
    }

    func text(of package: Package) -> String {
        package.texts.filter(texts.indices.contains).map { texts[$0] }.joined(separator: "\n\n")
    }
}

struct AcknowledgementsView: View {
    @State private var all = Acknowledgements(packages: [], texts: [])

    var body: some View {
        #if os(macOS)
            NavigationStack { list }
                .frame(minWidth: 480, minHeight: 400)
        #else
            list
        #endif
    }

    private var list: some View {
        List(all.packages) { package in
            // The settings only have a path for their own pages.
            NavigationLink {
                LicenseView(package: package, text: all.text(of: package))
            } label: {
                LabeledContent {
                    Text(verbatim: package.license)
                } label: {
                    Text(verbatim: package.name)
                }
            }
        }
        .navigationTitle("Acknowledgements")
        .task { all = Acknowledgements.load() }
    }
}

private struct LicenseView: View {
    let package: Acknowledgements.Package
    let text: String

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                if let url = package.url.flatMap(URL.init(string:)) {
                    Link(destination: url) { Text(verbatim: url.absoluteString) }
                }
                Text(verbatim: text)
                    .font(.caption.monospaced())
                    .textSelection(.enabled)
            }
            .padding()
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .navigationTitle(Text(verbatim: package.id))
    }
}

private struct AboutLinks: View {
    var body: some View {
        Link("Source Code", destination: AppInfo.source)
        Link("Contact Support", destination: AppInfo.support)
        Link("Legal Notice", destination: AppInfo.legalNotice)
    }
}

#if os(macOS)
    struct AboutWindow: View {
        static let id = "about"
        static let acknowledgements = "acknowledgements"
        @Environment(\.openWindow) private var openWindow

        var body: some View {
            VStack(spacing: 16) {
                Image(nsImage: NSApp.applicationIconImage)
                    .resizable()
                    .frame(width: 96, height: 96)
                    .accessibilityHidden(true)
                VStack(spacing: 4) {
                    Text(verbatim: "Clam")
                        .font(.title2.weight(.semibold))
                    Text("Version \(AppInfo.version)")
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
                HStack(spacing: 16) { AboutLinks() }
                Button("Acknowledgements") { openWindow(id: Self.acknowledgements) }
                VStack(spacing: 4) {
                    Text("Free software under the GNU General Public License 3.0.")
                    Text(verbatim: AppInfo.copyright)
                }
                .font(.callout)
                .foregroundStyle(.secondary)
            }
            .padding(28)
            .frame(width: 420)
        }
    }
#else
    /// A page of the settings.
    struct AboutSettings: View {
        var body: some View {
            Form {
                Section {
                    LabeledContent("Version") { Text(verbatim: AppInfo.version) }
                }
                Section {
                    AboutLinks()
                    NavigationLink("Acknowledgements") { AcknowledgementsView() }
                } footer: {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Free software under the GNU General Public License 3.0.")
                        Text(verbatim: AppInfo.copyright)
                    }
                    .foregroundStyle(.secondary)
                }
            }
        }
    }
#endif
