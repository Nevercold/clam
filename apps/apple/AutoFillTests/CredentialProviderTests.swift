import AuthenticationServices
import ObjectiveC
import XCTest

/// Keeps what the system would get.
private final class Context: ASCredentialProviderExtensionContext {
    var results: [Any] = []

    override func completeRequest(
        withSelectedCredential credential: ASPasswordCredential, completionHandler: ((Bool) -> Void)? = nil
    ) { results.append(credential) }

    override func completeOneTimeCodeRequest(
        using credential: ASOneTimeCodeCredential, completionHandler: ((Bool) -> Void)? = nil
    ) { results.append(credential) }

    override func completeAssertionRequest(
        using credential: ASPasskeyAssertionCredential, completionHandler: ((Bool) -> Void)? = nil
    ) { results.append(credential) }

    override func completeRegistrationRequest(
        using credential: ASPasskeyRegistrationCredential, completionHandler: ((Bool) -> Void)? = nil
    ) { results.append(credential) }

    override func cancelRequest(withError error: any Error) { results.append(error) }

    @available(iOS 26.2, *)
    override func completeSavePasswordRequest(completionHandler: ((Bool) -> Void)? = nil) { results.append("saved") }

    @available(iOS 26.2, *)
    override func completeGeneratePasswordRequest(
        results passwords: [ASGeneratedPassword], completionHandler: ((Bool) -> Void)? = nil
    ) { results.append(passwords) }
}

/// The extension as the system uses it, only without the process around it.
final class CredentialProviderTests: AccountTests {
    private var context: Context!
    private var provider: CredentialProvider!
    private var screen: Screen!

    override func setUp() async throws {
        try await super.setUp()
        context = Context()
        let context: Context = context
        let getter: @convention(block) (AnyObject) -> AnyObject = { _ in context }
        class_replaceMethod(
            CredentialProvider.self, NSSelectorFromString("extensionContext"), imp_implementationWithBlock(getter), "@@:")
        provider = CredentialProvider()
        screen = try Screen(provider)
    }

    override func tearDown() async throws {
        screen.close()
        (screen, provider, context) = (nil, nil, nil)
        try await super.tearDown()
    }

    private var model: FillModel {
        get throws {
            let model = Mirror(reflecting: provider!).children.first { $0.label == "model" }?.value
            return try XCTUnwrap(model as? FillModel)
        }
    }

    private func unlock() async throws {
        _ = try await screen.waitFor(String(localized: "Vault Is Locked"))
        try await unlock(model)
    }

    private func service(_ url: String) -> ASCredentialServiceIdentifier {
        ASCredentialServiceIdentifier(identifier: url, type: .URL)
    }

    private func assertCancelled(_ code: ASExtensionError.Code, line: UInt = #line) {
        XCTAssertEqual((context.results.last as? ASExtensionError)?.code, code, line: line)
    }

    func testListOfPasswords() async throws {
        provider.prepareCredentialList(for: [service("https://shop.example")])
        try await unlock()
        try await screen.tap("Shop")
        let credential = try XCTUnwrap(context.results.last as? ASPasswordCredential)
        XCTAssertEqual([credential.user, credential.password], ["ada", "Shop password"])
    }

    func testListOfCodes() async throws {
        provider.prepareOneTimeCodeCredentialList(for: [service("https://shop.example")])
        try await unlock()
        try await screen.tap("Shop")
        XCTAssertEqual((context.results.last as? ASOneTimeCodeCredential)?.code.count, 6)
    }

    func testNothingMatches() async throws {
        provider.prepareCredentialList(for: [service("https://other.example")])
        try await unlock()
        _ = try await screen.waitFor("other.example")
        try await screen.tap(String(localized: "Cancel"))
        assertCancelled(.userCanceled)
    }

    func testSearching() async throws {
        provider.prepareCredentialList(for: [service("https://other.example")])
        try await unlock()
        let search = String(localized: "Search All Logins")
        try await screen.type("nothing", into: search)
        XCTAssertNil(screen.find("Bank"))
        try await screen.type("ban", into: search)
        try await screen.waitFor(String(localized: "Other Websites"))
        try await screen.tap("Bank")
        XCTAssertEqual((context.results.last as? ASPasswordCredential)?.password, "Bank password")
    }

    @available(iOS 26.2, *)
    private func saving(
        _ service: ASCredentialServiceIdentifier, _ user: String, _ password: String, title: String? = nil
    ) -> ASSavePasswordRequest {
        ASSavePasswordRequest(
            serviceIdentifier: service, credential: ASPasswordCredential(user: user, password: password), title: title,
            sessionID: "1", event: .userInitiated)
    }

    func testSavingPasswords() async throws {
        guard #available(iOS 26.2, *) else { throw XCTSkip("the system can't ask for this yet") }
        let new = saving(service("https://ben:x@new.example/signup?token=secret#y"), "ben", "first", title: "New")
        provider.performWithoutUserInteractionIfPossible(savePasswordRequest: new)
        assertCancelled(.userInteractionRequired)
        provider.prepareInterface(for: saving(service("https://new.example"), "ben", ""))
        assertCancelled(.failed)

        provider.prepareInterface(for: new)
        try await unlock()
        try await screen.waitFor("ben")
        try await screen.tap(String(localized: "Save Password"))
        try await wait(for: model)
        XCTAssertEqual(context.results.last as? String, "saved")
        _ = try session.sync()
        XCTAssertEqual(try item("New").urls, ["https://new.example"], "the rest can contain secrets")

        provider.prepareInterface(for: saving(service("https://shop.example"), "ADA", "second"))
        try await unlock()
        try await screen.tap(String(localized: "Replace Password"))
        try await wait(for: model)
        _ = try session.sync()
        XCTAssertEqual(try item("Shop").text("password"), "second")

        let app = ASCredentialServiceIdentifier(identifier: "com.example.app", type: .app)
        provider.prepareInterface(for: saving(app, "ada", "third", title: "App"))
        try await unlock()
        try await screen.tap(String(localized: "Save Password"))
        try await wait(for: model)
        _ = try session.sync()
        XCTAssertEqual(try item("App").urls, [], "the ID of an app is not an address")
    }

    func testSuggestedPasswords() throws {
        guard #available(iOS 26.2, *) else { throw XCTSkip("the system can't ask for this yet") }
        func suggest(_ rules: String?, quirks: String? = nil) throws -> [ASGeneratedPassword] {
            provider.performWithoutUserInteraction(
                generatePasswordsRequest: ASGeneratePasswordsRequest(
                    serviceIdentifier: service("https://shop.example"), passwordFieldPasswordRules: rules,
                    confirmPasswordFieldPasswordRules: nil, passwordRulesFromQuirks: quirks))
            return try XCTUnwrap(context.results.last as? [ASGeneratedPassword])
        }
        let free = try suggest(nil)
        XCTAssertEqual(free.map(\.kind), [.strong, .alphanumeric, .passphrase])
        XCTAssertEqual(Set(free.map(\.value)).count, 3)
        for passwords in [try suggest("maxlength: 12;"), try suggest("", quirks: "maxlength: 12;")] {
            XCTAssertTrue(passwords.allSatisfy { (1...12).contains($0.value.count) })
        }
    }

    func testNothingIsFilledWithoutTheUser() throws {
        let identity = ASPasswordCredentialIdentity(
            serviceIdentifier: service("https://shop.example"), user: "ada", recordIdentifier: nil)
        provider.provideCredentialWithoutUserInteraction(for: ASPasswordCredentialRequest(credentialIdentity: identity))
        assertCancelled(.userInteractionRequired)
    }

    func testSuggestions() async throws {
        let record = AutoFillIdentity.recordIdentifier(of: try item("Bank"))
        let identity = ASPasswordCredentialIdentity(
            serviceIdentifier: service("https://bank.example"), user: "ada", recordIdentifier: record)
        provider.prepareInterfaceToProvideCredential(for: ASPasswordCredentialRequest(credentialIdentity: identity))
        try await unlock()
        XCTAssertEqual((context.results.last as? ASPasswordCredential)?.password, "Bank password")
    }

    private func passkeyRequest(
        id: Data = Data(), algorithms: [ASCOSEAlgorithmIdentifier] = [.ES256]
    ) -> ASPasskeyCredentialRequest {
        let identity = ASPasskeyCredentialIdentity(
            relyingPartyIdentifier: "shop.example", userName: "ada", credentialID: id, userHandle: Data([7]),
            recordIdentifier: nil)
        return ASPasskeyCredentialRequest(
            credentialIdentity: identity, clientDataHash: Data(repeating: 1, count: 32),
            userVerificationPreference: .preferred, supportedAlgorithms: algorithms)
    }

    func testPasskeys() async throws {
        provider.prepareInterface(forPasskeyRegistration: passkeyRequest(algorithms: []))
        assertCancelled(.failed)

        provider.prepareInterface(forPasskeyRegistration: passkeyRequest())
        try await unlock()
        try await screen.tap(String(localized: "Choose Another Login…"))
        try await screen.tap(String(localized: "Back"))
        try await screen.tap(String(localized: "Choose Another Login…"))
        try await screen.type("ban", into: String(localized: "Search All Logins"))
        try await screen.waitUntilGone("Shop")
        try await screen.tap("Bank")
        _ = try await screen.waitFor("Bank (ada)")
        try await screen.tap(String(localized: "Create Passkey"))
        for _ in 0..<100 where !(context.results.last is ASPasskeyRegistrationCredential) {
            try await Task.sleep(for: .milliseconds(50))
        }
        let created = try XCTUnwrap(context.results.last as? ASPasskeyRegistrationCredential)
        XCTAssertEqual(created.relyingParty, "shop.example")
        _ = try session.sync()
        XCTAssertEqual(try item("Bank").passkeys.map(\.id), [created.credentialID])

        provider.prepareInterfaceToProvideCredential(for: passkeyRequest(id: created.credentialID))
        try await unlock()
        let assertion = try XCTUnwrap(context.results.last as? ASPasskeyAssertionCredential)
        XCTAssertEqual(assertion.credentialID, created.credentialID)
        XCTAssertEqual(assertion.userHandle, Data([7]))

        // Without a choice there is a list.
        let request = PasskeyRequest(relyingParty: "shop.example", clientDataHash: Data(repeating: 2, count: 32))
        try model.start(.passkey(request), for: ["shop.example"])
        try await unlock()
        try await screen.waitFor(String(localized: "Passkeys"))
        try await screen.tap("Bank")
        try await wait(for: model)
        let chosen = try XCTUnwrap(context.results.last as? ASPasskeyAssertionCredential)
        XCTAssertEqual(chosen.clientDataHash, request.clientDataHash)
        XCTAssertFalse(chosen === assertion)
    }
}
