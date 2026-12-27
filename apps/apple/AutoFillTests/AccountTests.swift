import XCTest

/// Tests with an account in the directory of the app. Needs a server that lets
/// anyone register, see README.md.
@MainActor
class AccountTests: XCTestCase {
    nonisolated static let password = "correct horse battery staple"

    private(set) var session: Session!
    var home: String { session.snapshot().vaults[0].id }

    override func setUp() async throws {
        continueAfterFailure = false
        Storage.prepare()
        try removeAccount(directory: Storage.directory)
        let account = Account(
            server: ProcessInfo.processInfo.environment["VAULT_TEST_SERVER"] ?? "http://127.0.0.1:18081",
            email: "ada.\(UUID().uuidString.lowercased())@example.org", password: Self.password)
        while session == nil {
            do {
                session = try Session.register(
                    directory: Storage.directory, account: account, kind: .master, kit: newEmergencyKit(), invite: nil)
            } catch VaultError.TooManyRequests {
                // All tests come from the same address.
                try await Task.sleep(for: .seconds(5))
            }
        }
        try addLogin("Shop", url: "https://shop.example")
        try addLogin("Bank", url: "https://bank.example")
    }

    override func tearDown() async throws {
        session = nil
        try removeAccount(directory: Storage.directory)
    }

    private func addLogin(_ title: String, url: String) throws {
        var draft = ItemDraft(kind: .login, vaultId: home)
        draft.title = title
        draft.texts = ["username": "ada", "password": "\(title) password", "totp": "GEZDGNBVGY3TQOJQ"]
        draft.urls[0].url = url
        _ = try session.saveItem(vaultId: home, id: nil, fields: draft.changes.fields, removed: [])
    }

    func item(_ title: String) throws -> VaultItem {
        try XCTUnwrap(session.snapshot().items.first { $0.title == title })
    }

    /// Opens the account and waits for the list or the result.
    func unlock(_ model: FillModel, line: UInt = #line) async throws {
        model.unlock(password: Self.password)
        try await wait(for: model, line: line)
        XCTAssertTrue(model.isUnlocked || model.isFinished, model.message ?? "", line: line)
    }

    func wait(for model: FillModel, line: UInt = #line) async throws {
        for _ in 0..<200 where model.isWorking { try await Task.sleep(for: .milliseconds(50)) }
        XCTAssertFalse(model.isWorking, line: line)
    }
}
