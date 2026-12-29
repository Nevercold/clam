import SwiftUI

enum IconColor: String, CaseIterable {
    case blue, teal, green, yellow, orange, red, pink, purple, brown, gray

    var color: Color {
        switch self {
        case .blue: .blue
        case .teal: .teal
        case .green: .green
        case .yellow: .yellow
        case .orange: .orange
        case .red: .red
        case .pink: .pink
        case .purple: .purple
        case .brown: .brown
        case .gray: .gray
        }
    }

    var title: LocalizedStringResource {
        switch self {
        case .blue: "Blue"
        case .teal: "Teal"
        case .green: "Green"
        case .yellow: "Yellow"
        case .orange: "Orange"
        case .red: "Red"
        case .pink: "Pink"
        case .purple: "Purple"
        case .brown: "Brown"
        case .gray: "Gray"
        }
    }
}

/// An icon that the user has chosen, stored as `cart` or `cart blue`.
struct CustomIcon: Equatable {
    var symbol: String
    var color: IconColor?

    static let symbols = [
        "key", "lock", "person", "person.2", "house", "building.2", "building.columns", "briefcase", "globe", "network",
        "wifi", "server.rack", "desktopcomputer", "laptopcomputer", "iphone", "gamecontroller", "tv", "film",
        "music.note", "headphones", "photo", "camera", "book", "newspaper", "graduationcap", "envelope", "phone",
        "bubble.left", "cart", "bag", "creditcard", "banknote", "gift", "fork.knife", "cup.and.saucer", "car",
        "tram", "airplane", "bed.double", "map", "heart", "cross.case", "pawprint", "leaf", "bolt", "flame", "drop",
        "star", "flag", "bell", "cloud", "folder", "doc.text", "hammer", "wrench.and.screwdriver", "terminal",
        "note.text", "person.text.rectangle", "square.grid.2x2",
    ]

    init(symbol: String, color: IconColor?) {
        self.symbol = symbol
        self.color = color
    }

    /// Nil for symbols of newer versions.
    init?(_ text: String?) {
        let parts = (text ?? "").split(separator: " ").map(String.init)
        guard let symbol = parts.first, Self.symbols.contains(symbol) else { return nil }
        self.init(symbol: symbol, color: parts.dropFirst().first.flatMap(IconColor.init))
    }

    var text: String { [symbol, color?.rawValue].compactMap(\.self).joined(separator: " ") }
}

struct ItemIcon: View {
    let item: VaultItem
    @Environment(AppModel.self) private var model
    @AppStorage(SiteIcons.key) private var showsSiteIcons = false
    @ScaledMetric private var size: Double

    init(item: VaultItem, size: Double = 24) {
        self.item = item
        _size = ScaledMetric(wrappedValue: size)
    }

    var body: some View {
        let custom = CustomIcon(item.text(FieldName.icon))
        let host = showsSiteIcons && custom == nil ? item.iconHost : nil
        Group {
            if let custom {
                Image(systemName: custom.symbol).foregroundStyle(custom.color?.color ?? .accentColor)
            } else if let host, let image = model.siteIcons.images[host] {
                Image(decorative: image, scale: 1)
                    .resizable()
                    .scaledToFit()
                    .clipShape(.rect(cornerRadius: 5))
            } else {
                // Without a style the list tints the symbol and keeps it legible in a selected row.
                Image(systemName: item.itemKind.symbol)
            }
        }
        .font(size > 30 ? .title : nil)
        .frame(width: size, height: size)
        .accessibilityHidden(true)
        .task(id: host) {
            if let host { model.siteIcons.load(host) }
        }
    }
}

struct IconPicker: View {
    let kind: ItemKind
    /// As it is stored.
    @Binding var text: String
    @Environment(\.dismiss) private var dismiss

    private var icon: CustomIcon? { CustomIcon(text) }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                #if os(iOS)
                    Button("Done") { dismiss() }
                        .bold()
                        .frame(maxWidth: .infinity, alignment: .trailing)
                #endif
                LazyVGrid(columns: [GridItem(.adaptive(minimum: Self.size), spacing: 6)], spacing: 6) {
                    ForEach(IconColor.allCases, id: \.self) { color in
                        cell(
                            "circle.fill", label: Text(color.title), color: color.color, isSelected: icon?.color == color
                        ) {
                            text = CustomIcon(symbol: icon?.symbol ?? kind.symbol, color: color).text
                        }
                    }
                }
                Divider()
                LazyVGrid(columns: [GridItem(.adaptive(minimum: Self.size), spacing: 6)], spacing: 6) {
                    cell(kind.symbol, label: Text("Automatic"), color: .secondary, isSelected: icon == nil) { text = "" }
                    ForEach(CustomIcon.symbols, id: \.self) { symbol in
                        cell(
                            symbol, label: Text(verbatim: symbol.replacing(".", with: " ")),
                            color: icon?.color?.color ?? .accentColor, isSelected: icon?.symbol == symbol
                        ) {
                            text = CustomIcon(symbol: symbol, color: icon?.color).text
                        }
                    }
                }
            }
            .padding()
        }
        .frame(idealWidth: 340, idealHeight: 360)
    }

    #if os(macOS)
        private static let size = 32.0
    #else
        private static let size = 44.0
    #endif

    private func cell(
        _ symbol: String, label: Text, color: Color, isSelected: Bool, action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            Image(systemName: symbol)
                .foregroundStyle(color)
                .frame(width: Self.size, height: Self.size)
                .background(isSelected ? Color.accentColor.opacity(0.18) : .clear, in: .rect(cornerRadius: 8))
                .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .accessibilityLabel(label)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }
}
