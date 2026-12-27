import XCTest

@testable import VaultApp

/// Needs a server that lets anyone register, see README.md.
@MainActor
class ServerTests: XCTestCase {
    nonisolated static let password = "correct horse battery staple"
    nonisolated static let newPassword = "seven purple lamps in winter"

    let server = ProcessInfo.processInfo.environment["VAULT_TEST_SERVER"] ?? "http://127.0.0.1:18081"
    private var models: [AppModel] = []
    private let directory = URL.temporaryDirectory.appending(path: UUID().uuidString)

    override func setUp() async throws {
        continueAfterFailure = false
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        try removeAccount(directory: Storage.directory)
    }

    override func tearDown() async throws {
        for model in models { model.lock() }
        models = []
        try? FileManager.default.removeItem(at: directory)
        // Work in the background may still use the files.
        for _ in 0..<100 {
            do { return try removeAccount(directory: Storage.directory) } catch {
                try await Task.sleep(for: .milliseconds(50))
            }
        }
        try removeAccount(directory: Storage.directory)
    }

    func path(_ name: String) -> String {
        directory.appending(path: name).path(percentEncoded: false)
    }

    /// Creates an account. Without a directory it is the one of the app.
    func register(_ name: String, in directory: String = Storage.directory) throws -> Session {
        let account = Account(
            server: server, email: "\(name).\(UUID().uuidString.lowercased())@example.org", password: Self.password)
        let session = try patiently {
            try Session.register(
                directory: directory, account: account, kind: .master, kit: newEmergencyKit(), invite: nil)
        }
        // The account exists even if the login after it was one too many.
        do { _ = try session.sync() } catch VaultError.SignedOut {
            try patiently { try session.reconnect(password: Self.password, secretKey: nil) }
        }
        return session
    }

    /// All tests come from the same address, and the server limits what one can do.
    func patiently<T>(_ work: () throws -> T) throws -> T {
        while true {
            do { return try work() } catch VaultError.TooManyRequests {
                Thread.sleep(forTimeInterval: 5)
            }
        }
    }

    func newModel() -> AppModel {
        let model = AppModel()
        models.append(model)
        return model
    }

    func openModel() throws -> AppModel {
        let model = newModel()
        model.open(try register("ada"))
        return model
    }

    /// Both have compared their fingerprints.
    func introduce(_ a: Session, _ b: Session) throws {
        try a.addContact(contact: a.findPerson(email: b.email()))
        try b.addContact(contact: b.findPerson(email: a.email()))
    }

    /// For the message of a failed test.
    var state: String { "\(models.compactMap(\.errorMessage))" }

    func wait(
        _ reason: String, line: UInt = #line, until isTrue: () throws -> Bool
    ) async throws {
        for _ in 0..<600 {
            if try isTrue() { return }
            try await Task.sleep(for: .milliseconds(50))
        }
        XCTFail("waited too long for \(reason), \(state)", line: line)
    }

    func assertWrongPassword(line: UInt = #line, _ work: () async throws -> Void) async {
        do {
            try await work()
            XCTFail("no error", line: line)
        } catch VaultError.WrongPassword {
        } catch {
            XCTFail("\(error)", line: line)
        }
    }
}
