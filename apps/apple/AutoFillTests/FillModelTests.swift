import AuthenticationServices
import XCTest

final class FillModelTests: AccountTests {
    private var results: [FillModel.Result] = []

    private func start(_ kind: FillModel.Kind, for service: String, record: String? = nil) async throws -> FillModel {
        let model = FillModel()
        results = []
        model.finish = { [weak self] in self?.results.append($0) }
        model.start(kind, for: [service], record: record)
        try await unlock(model)
        return model
    }

    func testPasswords() async throws {
        let model = try await start(.password, for: "https://shop.example/login")
        XCTAssertEqual(model.matching.map(\.title), ["Shop"])
        XCTAssertTrue(model.others.isEmpty, "nothing of other websites without a search")
        model.search = "ban"
        XCTAssertTrue(model.matching.isEmpty)
        XCTAssertEqual(model.others.map(\.title), ["Bank"])
        XCTAssertTrue(model.passkeys.isEmpty && model.loginsForNewPasskey.isEmpty && model.loginsForNewPassword.isEmpty)
        XCTAssertFalse(model.hasPasskeyForUser)
        model.search = ""
        model.fill(try item("Shop"))
        model.fill(try item("Bank"))
        guard case .password("ada", "Shop password") = results.first else { return XCTFail("\(results)") }
        XCTAssertEqual(results.count, 1, "only one answer")
        XCTAssertTrue(model.matching.isEmpty, "nothing stays in memory")
    }

    func testSuggestionsAreFilledRightAway() async throws {
        let record = AutoFillIdentity.recordIdentifier(of: try item("Bank"))
        _ = try await start(.password, for: "https://bank.example", record: record)
        guard case .password(_, "Bank password") = results.first else { return XCTFail("\(results)") }
        let model = try await start(.oneTimeCode, for: "https://bank.example", record: record)
        guard case .oneTimeCode(let code) = results.first else { return XCTFail("\(results)") }
        XCTAssertEqual(code.count, 6)
        XCTAssertTrue(model.isFinished)
        let other = try await start(.oneTimeCode, for: "https://bank.example", record: "gone/gone")
        XCTAssertTrue(results.isEmpty)
        other.fill(VaultItem(id: "1", vaultId: "v", kind: "login", title: "x", fields: [], deletedAt: nil))
        XCTAssertNotNil(other.message)
        XCTAssertTrue(results.isEmpty)
    }

    func testCodesAreCopiedWithThePassword() async throws {
        defer { Storage.defaults.removeObject(forKey: Clipboard.codesKey) }
        for (isOn, title, count) in [(false, "Bank", 0), (true, "Bank", 1), (true, "Shop", 0)] {
            Storage.defaults.set(isOn, forKey: Clipboard.codesKey)
            var copied: [String] = []
            let item = try item(title)
            let fields = title == "Shop" ? item.fields.filter { $0.name != "totp" } : item.fields
            let model = try await start(.password, for: "https://other.example")
            model.copy = { copied.append($0) }
            for _ in 0..<2 {
                model.fill(
                    VaultItem(
                        id: item.id, vaultId: item.vaultId, kind: "login", title: title, fields: fields, deletedAt: nil))
            }
            XCTAssertEqual(copied.map(\.count), Array(repeating: 6, count: count), "\(title) \(isOn)")
            guard case .password = results.first else { return XCTFail("\(results)") }
        }
    }

    func testCodesOfOneDomainCanBeToldApart() {
        func labels(_ urls: [String]) -> [String?] {
            let fields =
                urls.enumerated().map { Field(name: "url.\($0)", value: .url(url: $1, rule: .exactHost)) }
                + [
                    Field(name: "username", value: .text(text: "ada")),
                    Field(name: "totp", value: .text(text: "GEZDGNBVGY3TQOJQ")),
                ]
            let item = VaultItem(id: "1", vaultId: "v", kind: "login", title: "Office", fields: fields, deletedAt: nil)
            return AutoFillIdentity.identities(of: item).map { ($0 as? ASOneTimeCodeCredentialIdentity)?.label }
        }
        XCTAssertEqual(labels(["https://vpn.example.org/login"]), ["vpn.example.org (ada)"])
        XCTAssertEqual(labels(["vpn.example.org", "https://vpn.example.org/a"]), ["vpn.example.org (ada)"])
        XCTAssertEqual(labels(["vpn.example.org", "mail.example.org"]), ["Office (ada)"])
        XCTAssertEqual(labels(["vpn.example.org", "example.com"]), ["vpn.example.org (ada)", "example.com (ada)"])
    }

    func testOldSuggestionsAreNotFilled() async throws {
        let record = AutoFillIdentity.recordIdentifier(of: try item("Bank"))
        let model = try await start(.password, for: "https://shop.example", record: record)
        XCTAssertTrue(results.isEmpty, "the item is for another website")
        XCTAssertEqual(model.matching.map(\.title), ["Shop"])
    }

    func testTheSystemOnlyLearnsHosts() {
        let secret = "https://ada:word@shop.example/reset?token=1#x"
        XCTAssertEqual(AutoFillIdentity.service(secret, .exactHost)?.identifier, "https://shop.example")
        XCTAssertEqual(AutoFillIdentity.service(secret, .domain)?.identifier, "shop.example")
        XCTAssertEqual(AutoFillIdentity.service("shop.example/login", .exactHost)?.identifier, "https://shop.example")
        XCTAssertNil(AutoFillIdentity.service("ftp://shop.example", .domain))
        XCTAssertNil(AutoFillIdentity.service("shop.example", .regex))
    }

    func testWhatTheSystemLearns() throws {
        let shop = try item("Shop")
        let passkey = Field(
            name: "passkey.1",
            value: .passkey(
                credentialId: Data([1]), rpId: "shop.example", userName: "ada", userHandle: Data([2]), createdAt: 1))
        let pattern = Field(name: "url.2", value: .url(url: ".*", rule: .regex))
        func identities(_ fields: [Field], kind: String = "login", deletedAt: UInt64? = nil) -> [any ASCredentialIdentity] {
            AutoFillIdentity.identities(
                of: VaultItem(
                    id: shop.id, vaultId: shop.vaultId, kind: kind, title: "Shop", fields: fields, deletedAt: deletedAt))
        }
        let all = identities(shop.fields + [passkey, pattern])
        XCTAssertEqual(all.count, 3)
        XCTAssertEqual((all[0] as? ASPasskeyCredentialIdentity)?.credentialID, Data([1]))
        XCTAssertEqual((all[1] as? ASPasswordCredentialIdentity)?.user, "ada")
        XCTAssertEqual((all[2] as? ASOneTimeCodeCredentialIdentity)?.label, "shop.example (ada)")
        for identity in all {
            XCTAssertEqual(identity.recordIdentifier, AutoFillIdentity.recordIdentifier(of: shop))
            XCTAssertFalse("\(identity)".contains("Shop password"))
        }
        XCTAssertTrue(identities(shop.fields + [passkey], deletedAt: 1).isEmpty)
        XCTAssertEqual(identities(shop.fields + [passkey], kind: "note").count, 1)
        let withoutUser = identities(shop.fields.filter { $0.name != "username" && $0.name != "password" })
        XCTAssertEqual(withoutUser.map { ($0 as? ASOneTimeCodeCredentialIdentity)?.label }, ["shop.example"])
    }

    func testEachLoginIsSuggestedOnce() {
        let urls = [
            "https://account.apple.com", "https://tv.apple.com/de", "idmsa.apple.com", "https://icloud.com",
            "http://10.0.0.1", "http://10.0.0.2",
        ]
        let fields =
            urls.enumerated().map { Field(name: "url.\($0)", value: .url(url: $1, rule: .exactHost)) }
            + [Field(name: "password", value: .text(text: "x"))]
        let item = VaultItem(id: "1", vaultId: "v", kind: "login", title: "Apple", fields: fields, deletedAt: nil)
        let services = AutoFillIdentity.identities(of: item)
            .compactMap { ($0 as? ASPasswordCredentialIdentity)?.serviceIdentifier.identifier }
        XCTAssertEqual(
            services, ["https://account.apple.com", "https://icloud.com", "http://10.0.0.1", "http://10.0.0.2"])
    }

    func testWrongPasswordsAndCancelling() async throws {
        let model = FillModel()
        model.finish = { [weak self] in self?.results.append($0) }
        model.start(.password, for: [])
        model.unlock(password: "wrong")
        model.unlock(password: Self.password)
        try await wait(for: model)
        XCTAssertFalse(model.isUnlocked, "the second attempt was too early")
        XCTAssertEqual(model.message, VaultError.WrongPassword(message: "").userMessage)
        model.unlock(password: Self.password)
        XCTAssertNil(model.message)
        model.cancel()
        try await wait(for: model)
        XCTAssertFalse(model.isUnlocked)
        guard case .cancelled = results.first else { return XCTFail("\(results)") }
        XCTAssertEqual(results.count, 1)
    }

    func testEachRequestNeedsItsOwnApproval() async throws {
        let record = AutoFillIdentity.recordIdentifier(of: try item("Bank"))
        let model = FillModel()
        model.finish = { [weak self] in self?.results.append($0) }
        model.start(.password, for: ["https://shop.example"])
        model.unlock(password: Self.password)
        // The system asks for something else in the meantime.
        model.start(.password, for: ["https://bank.example"], record: record)
        try await Task.sleep(for: .seconds(4))
        XCTAssertFalse(model.isUnlocked || model.isFinished)
        XCTAssertTrue(results.isEmpty && model.matching.isEmpty)
        model.unlock(password: Self.password)
        try await wait(for: model)
        guard case .password(_, "Bank password") = results.first else { return XCTFail("\(results)") }
        XCTAssertEqual(results.count, 1)
    }

    private func registration(_ user: String, excluded: [Data] = []) -> PasskeyRegistrationRequest {
        PasskeyRegistrationRequest(
            relyingParty: "shop.example", userName: user, userHandle: Data(user.utf8),
            clientDataHash: Data(repeating: 1, count: 32), excluded: excluded)
    }

    func testPasskeys() async throws {
        let shop = try item("Shop")
        let creating = try await start(.registration(registration("ada")), for: "shop.example")
        XCTAssertFalse(creating.hasPasskeyForUser)
        XCTAssertEqual(creating.loginsForNewPasskey.map(\.id), [shop.id])
        creating.createPasskey(in: SaveTarget(shop))
        try await wait(for: creating)
        guard case .registration(_, let passkey) = results.first else { return XCTFail("\(results)") }
        XCTAssertFalse(passkey.attestationObject.isEmpty)
        let second = try await start(.registration(registration("ben")), for: "shop.example")
        second.createPasskey(in: .newItem(vault: home))
        try await wait(for: second)

        let again = try await start(.registration(registration("ada")), for: "shop.example")
        XCTAssertTrue(again.hasPasskeyForUser)
        _ = try await start(.registration(registration("ada", excluded: [passkey.credentialId])), for: "shop.example")
        guard case .alreadyRegistered = results.first else { return XCTFail("\(results)") }

        var request = PasskeyRequest(relyingParty: "shop.example", clientDataHash: Data(repeating: 1, count: 32))
        let model = try await start(.passkey(request), for: "shop.example")
        XCTAssertEqual(Set(model.passkeys.map(\.passkey.userName)), ["ada", "ben"])
        request.allowed = [passkey.credentialId]
        let strict = try await start(.passkey(request), for: "shop.example")
        XCTAssertEqual(strict.passkeys.map(\.passkey.id), [passkey.credentialId])
        strict.use(strict.passkeys[0].passkey)
        try await wait(for: strict)
        guard case .passkey(_, passkey.credentialId, let assertion) = results.first else {
            return XCTFail("\(results)")
        }
        XCTAssertEqual(assertion.userHandle, Data("ada".utf8))
        XCTAssertFalse(assertion.signature.isEmpty)
        request.chosen = passkey.credentialId
        _ = try await start(.passkey(request), for: "shop.example")
        guard case .passkey = results.first else { return XCTFail("\(results)") }
        request.chosen = Data([1])
        let unknown = try await start(.passkey(request), for: "shop.example")
        XCTAssertNotNil(unknown.message)
        XCTAssertTrue(results.isEmpty)
    }

    private func entered(_ user: String, _ password: String) -> EnteredLogin {
        EnteredLogin(title: "shop.example", url: "https://shop.example", userName: user, password: password)
    }

    func testNewPasswords() async throws {
        _ = try await start(.saving(entered("ada", "Shop password")), for: "https://shop.example")
        guard case .saved = results.first else { return XCTFail("known logins are not saved again") }

        let login = entered("ADA", "new")
        let model = try await start(.saving(login), for: "https://shop.example")
        XCTAssertEqual(model.loginsForNewPassword.map(\.title), ["Shop"])
        model.save(login, in: SaveTarget(try item("Shop")))
        try await wait(for: model)
        guard case .saved = results.first else { return XCTFail("\(results)") }

        let other = entered("ben", "new")
        let second = try await start(.saving(other), for: "https://shop.example")
        XCTAssertTrue(second.loginsForNewPassword.isEmpty)
        second.save(other, in: .newItem(vault: home))
        try await wait(for: second)
        // The app takes them over.
        _ = try session.sync()
        XCTAssertEqual(try item("Shop").text("password"), "new")
        XCTAssertEqual(try item("shop.example").text("username"), "ben")
    }
}
