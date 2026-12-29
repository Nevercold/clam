import CryptoKit
import SwiftUI

/// Knows the passwords from public data leaks. It only gets the start of a hash,
/// which hundreds of passwords have in common.
struct LeakService: Sendable {
    private let session: URLSession

    init(protocols: [URLProtocol.Type]? = nil) {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.urlCredentialStorage = nil
        configuration.urlCache = nil
        configuration.timeoutIntervalForRequest = 20
        // With padding, the length of an answer does not tell which one it is.
        configuration.httpAdditionalHeaders = ["User-Agent": "Clam", "Accept-Language": "en", "Add-Padding": "true"]
        if let protocols { configuration.protocolClasses = protocols }
        session = URLSession(configuration: configuration)
    }

    static func hash(_ password: String) -> String {
        Insecure.SHA1.hash(data: Data(password.utf8)).map { String(format: "%02X", $0) }.joined()
    }

    /// Hashes that start with these 5 characters, and how often they were found.
    func leaks(startingWith prefix: String) async throws -> [String: Int] {
        guard let url = URL(string: "https://api.pwnedpasswords.com/range/\(prefix)") else { throw URLError(.badURL) }
        let (data, response) = try await session.data(from: url)
        guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw URLError(.badServerResponse) }
        var leaks: [String: Int] = [:]
        for line in String(decoding: data, as: UTF8.self).split(whereSeparator: \.isNewline) {
            let parts = line.split(separator: ":")
            // The padding has a count of 0.
            if parts.count == 2, let count = Int(parts[1]), count > 0 { leaks[prefix + parts[0]] = count }
        }
        return leaks
    }
}

/// Compares the passwords with known leaks when the user asks for it. The result
/// is only in memory, and gone when the account is locked.
@MainActor
@Observable
final class PasswordCheck {
    enum Phase: Equatable {
        case ready
        case running(done: Int, total: Int)
        case finished
        case failed
    }

    struct Leak {
        let item: VaultItem
        let count: Int
    }

    private(set) var phase = Phase.ready
    private var found: [String: Int] = [:]
    @ObservationIgnored private var task: Task<Void, Never>?
    @ObservationIgnored private let service: LeakService

    init(service: LeakService = LeakService()) {
        self.service = service
    }

    private static func passwords(in items: [VaultItem]) -> [(item: VaultItem, password: String)] {
        items.compactMap { item in
            guard item.deletedAt == nil, let password = item.text("password"), !password.isEmpty else { return nil }
            return (item, password)
        }
    }

    static func hasPasswords(_ items: [VaultItem]) -> Bool { !passwords(in: items).isEmpty }

    /// The most common ones first. Those that have been changed since are gone.
    func leaks(in items: [VaultItem]) -> [Leak] {
        guard !found.isEmpty else { return [] }
        return Self.passwords(in: items)
            .compactMap { item, password in found[LeakService.hash(password)].map { Leak(item: item, count: $0) } }
            .sorted { $0.count > $1.count }
    }

    func start(_ items: [VaultItem]) {
        clear()
        let hashes = Set(Self.passwords(in: items).map { LeakService.hash($0.password) })
        let prefixes = Array(Set(hashes.map { String($0.prefix(5)) }))
        phase = .running(done: 0, total: prefixes.count)
        let service = service
        task = Task {
            do {
                var result: [String: Int] = [:]
                try await withThrowingTaskGroup(of: [String: Int].self) { group in
                    var waiting = prefixes.makeIterator()
                    func startNext() {
                        if let prefix = waiting.next() {
                            group.addTask { try await service.leaks(startingWith: prefix) }
                        }
                    }
                    for _ in 0..<8 { startNext() }
                    var done = 0
                    for try await leaks in group {
                        result.merge(leaks.filter { hashes.contains($0.key) }) { old, _ in old }
                        done += 1
                        if !Task.isCancelled { phase = .running(done: done, total: prefixes.count) }
                        startNext()
                    }
                }
                try Task.checkCancellation()
                (found, phase) = (result, .finished)
            } catch {
                if !Task.isCancelled { phase = .failed }
            }
        }
    }

    func clear() {
        task?.cancel()
        task = nil
        (found, phase) = ([:], .ready)
    }
}

struct PasswordCheckView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    private var check: PasswordCheck { model.passwordCheck }

    var body: some View {
        NavigationStack {
            Form {
                switch check.phase {
                case .ready:
                    startSection("Check Passwords")
                case .running(let done, let total):
                    ProgressView("Checking…", value: Double(done), total: Double(max(total, 1)))
                case .finished:
                    results
                    startSection("Check Again")
                case .failed:
                    ErrorLabel(String(localized: "The passwords could not be checked. Check your connection."))
                    startSection("Check Again")
                }
            }
            .formStyle(.grouped)
            .navigationTitle("Check Passwords")
            .inlineTitle()
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
        .sheetSize(width: 460, height: 420)
        .onDisappear {
            if case .running = check.phase { check.clear() }
        }
    }

    private func startSection(_ title: LocalizedStringKey) -> some View {
        Section {
            Button(title) { check.start(model.snapshot.items) }
                .disabled(!PasswordCheck.hasPasswords(model.snapshot.items))
        } footer: {
            Text("Clam asks the service Have I Been Pwned whether your passwords are in known data leaks. Your passwords stay on this device. The service sees your IP address and the first 5 of the 40 characters of each hash, which many passwords have in common.")
                .foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private var results: some View {
        let leaks = check.leaks(in: model.snapshot.items)
        if leaks.isEmpty {
            Label("None of your passwords is in a known leak.", systemImage: "checkmark.shield")
        } else {
            Section {
                ForEach(leaks, id: \.item.id) { row(for: $0) }
            } header: {
                Text("In Known Leaks")
            } footer: {
                Text("Change these passwords on the websites, then here. This does not mean that someone has used your account.")
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func row(for leak: PasswordCheck.Leak) -> some View {
        Button { model.sheet = .editor(ItemDraft(leak.item)) } label: {
            Label {
                VStack(alignment: .leading, spacing: 2) {
                    Text(leak.item.title)
                    Text("Occurrences: \(leak.count)")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(.rect)
            } icon: {
                ItemIcon(item: leak.item)
            }
        }
        .buttonStyle(.plain)
        .disabled(!model.canEdit(leak.item))
    }
}
