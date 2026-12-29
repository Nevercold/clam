import XCTest

@testable import VaultApp

final class PasswordCheckTests: ViewTests {
    /// The hash of "password" in two parts.
    private let (prefix, rest) = ("5BAA6", "1E4C9B93F3F0682250B6CF8331B7EE68FD8")

    override func setUp() async throws {
        try await super.setUp()
        Websites.answers = [:]
        Websites.requests = []
    }

    private func item(_ title: String, _ password: String, deletedAt: UInt64? = nil) -> VaultItem {
        VaultItem(
            id: title, vaultId: "v", kind: "login", title: title,
            fields: [Field(name: "password", value: .text(text: password))], deletedAt: deletedAt)
    }

    private func answer(_ text: String, for prefix: String) {
        Websites.answers["https://api.pwnedpasswords.com/range/\(prefix)"] = .contents(Data(text.utf8))
    }

    func testOnlyTheStartOfAHashIsSent() async throws {
        XCTAssertEqual(LeakService.hash("password"), prefix + rest)
        let good = "a much better one"
        answer("\(rest):42\r\n0000000000000000000000000000000000A:7\r\n", for: prefix)
        let hash = LeakService.hash(good)
        answer("\(hash.dropFirst(5)):0\r\nnonsense\r\n", for: String(hash.prefix(5)))
        let check = PasswordCheck(service: LeakService(protocols: [Websites.self]))
        var items = [item("One", "password"), item("Two", "password"), item("Three", good), item("Old", "x", deletedAt: 1)]
        check.start(items)
        try await wait("the result") { check.phase == .finished }
        XCTAssertEqual(Set(check.leaks(in: items).map(\.item.title)), ["One", "Two"])
        XCTAssertEqual(check.leaks(in: items).first?.count, 42)

        XCTAssertEqual(Websites.requests.count, 2, "once for the same password")
        for request in Websites.requests {
            XCTAssertEqual(request.url?.lastPathComponent.count, 5)
            XCTAssertEqual(request.value(forHTTPHeaderField: "Add-Padding"), "true")
            XCTAssertNil(request.value(forHTTPHeaderField: "Cookie"))
        }

        items[0] = item("One", good)
        XCTAssertEqual(check.leaks(in: items).map(\.item.title), ["Two"], "it was changed")
        check.clear()
        XCTAssertTrue(check.leaks(in: items).isEmpty)
        XCTAssertFalse(PasswordCheck.hasPasswords([item("Old", "x", deletedAt: 1), item("Empty", "")]))
    }

    func testTheSheet() async throws {
        let check = PasswordCheck(service: LeakService(protocols: [Websites.self]))
        let model = AppModel(passwordCheck: check)
        model.open(try register("ada", in: path("checked")))
        model.sheet = .passwordCheck
        let screen = try show(RootView(), for: model)
        try await screen.assertDisabled(text("Check Passwords"))
        XCTAssertTrue(Websites.requests.isEmpty)
        var draft = ItemDraft(kind: .login, vaultId: model.vaultForNewItems)
        draft.title = "Router"
        draft.texts = ["password": "password"]
        try await model.save(draft)

        try await screen.tap(text("Check Passwords"))
        try await screen.waitFor(text("The passwords could not be checked. Check your connection."))
        answer("", for: prefix)
        try await screen.tap(text("Check Again"))
        try await screen.waitFor(text("None of your passwords is in a known leak."))
        answer("\(rest):42", for: prefix)
        try await screen.tap(text("Check Again"))
        try await screen.waitFor(text("In Known Leaks"))
        try await screen.tap("Router")
        try await wait("the editor") { model.sheet?.id == "editor" }
        model.lock()
        XCTAssertEqual(check.phase, .ready)
    }
}
