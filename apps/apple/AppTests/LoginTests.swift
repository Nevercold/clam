import AuthenticationServices
import SwiftUI
import XCTest

@testable import VaultApp

/// Logins of organizations, with the identity provider and the key server from
/// README.md. It logs in whoever the address names, so no browser is needed.
final class LoginTests: ViewTests {
    private let issuer = "http://127.0.0.1:18082"
    private let keyServer = "http://127.0.0.1:18083"
    private var user = "ben.\(UUID().uuidString.lowercased())@example.org"

    /// Nil if the user closes the browser.
    private var browser: (@MainActor (URL) async -> URL?)?

    override func setUp() async throws {
        try await super.setUp()
        browser = { [weak self] in await self?.logIn(at: $0) }
        try replaceBrowser()
    }

    private func logIn(at address: URL) async -> URL? {
        let person = URL(string: "\(address.absoluteString)&user=\(user)")
        guard let person, let (data, _) = try? await URLSession.shared.data(from: person) else { return nil }
        return URL(string: String(decoding: data, as: UTF8.self))
    }

    private func replaceBrowser() throws {
        typealias Session = ASWebAuthenticationSession
        typealias Completion = @convention(block) (NSURL?, NSError?) -> Void
        typealias Initializer = @convention(c) (UnsafeRawPointer, Selector, NSURL, AnyObject, Completion) -> UnsafeRawPointer
        let make = NSSelectorFromString("initWithURL:callback:completionHandler:")
        let method = try XCTUnwrap(class_getInstanceMethod(Session.self, make))
        let original = method_getImplementation(method)
        let sessions = NSMapTable<AnyObject, Request>.weakToStrongObjects()
        let initialize: @convention(block) (UnsafeRawPointer, NSURL, AnyObject, @escaping Completion) -> UnsafeRawPointer = {
            let call = unsafeBitCast(original, to: Initializer.self)
            let result = call($0, make, $1, $2, $3)
            let session = Unmanaged<AnyObject>.fromOpaque(result).takeUnretainedValue()
            sessions.setObject(Request(address: $1 as URL, completion: $3), forKey: session)
            return result
        }
        let start: @convention(block) (AnyObject) -> Bool = { [weak self] session in
            guard let request = sessions.object(forKey: session) else { return false }
            Task { @MainActor in
                if let answer = await self?.browser?(request.address) {
                    request.completion(answer as NSURL, nil)
                } else {
                    let code = ASWebAuthenticationSessionError.canceledLogin.rawValue
                    request.completion(nil, NSError(domain: ASWebAuthenticationSessionErrorDomain, code: code))
                }
            }
            return true
        }
        method_setImplementation(method, imp_implementationWithBlock(initialize))
        let starting = try XCTUnwrap(class_getInstanceMethod(Session.self, #selector(Session.start)))
        let originalStart = method_setImplementation(starting, imp_implementationWithBlock(start))
        addTeardownBlock {
            method_setImplementation(method, original)
            method_setImplementation(starting, originalStart)
        }
    }

    private final class Request {
        let address: URL
        let completion: (NSURL?, NSError?) -> Void

        init(address: URL, completion: @escaping (NSURL?, NSError?) -> Void) {
            self.address = address
            self.completion = completion
        }
    }

    // MARK: Tests

    /// Creates an organization with logins in the settings.
    private func organization(of model: AppModel, keyServer: String?) async throws -> (String, Screen) {
        let id = try await model.perform { try $0.createOrganization(name: "Example") }
        let screen = try show(OrganizationView(id: id), for: model)
        try await screen.tap(text("Set up single sign-on"))
        try await screen.type(issuer, into: text("Issuer"))
        try await screen.type("vault", into: text("Client ID"))
        if let keyServer { try await screen.type(keyServer, into: text("Key Server")) }
        try await screen.tap(text("Save"))
        try await wait("the provider") { model.snapshot.organizations.first?.identityProvider != nil }
        try await screen.waitUntilClosed()
        return (id, screen)
    }

    func testMembersLogIn() async throws {
        let model = try openModel()
        let (id, screen) = try await organization(of: model, keyServer: nil)
        let link = try await model.perform { try $0.invite(id: id, note: "Ben") }

        let ben = openOther(try register("ben", in: path("ben")))
        user = try XCTUnwrap(ben.session?.email())
        let guest = try show(SettingsView(path: [.organizations]), for: ben)
        try await guest.tap(text("Join Organization…"))
        try await guest.type(link, into: text("Invitation Link"))
        try await guest.tap(text("Continue"))
        let logIn = browser
        browser = { _ in nil }
        try await guest.tap(text("Log In and Ask to Join"))
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertTrue(ben.snapshot.pendingOrganizations.isEmpty, "the browser was closed")
        browser = logIn
        try await guest.tap(text("Log In and Ask to Join"))
        try await wait("the request") { !ben.snapshot.pendingOrganizations.isEmpty }

        await model.syncAndWait()
        try await screen.waitFor(text("Logged in as \(user)"))
        try await screen.tap(text("Accept \(user)"))
        try await screen.answer(text("Accept"))
        try await wait("the member") { model.snapshot.organizations.first?.members.count == 2 }
        await ben.syncAndWait()
        XCTAssertEqual(ben.snapshot.organizations.first?.isAvailable, true)
    }

    func testListOfPeople() async throws {
        let model = try openModel()
        let (_, screen) = try await organization(of: model, keyServer: nil)
        try await screen.tap(text("Set up the list of people"))
        try await screen.waitFor("/scim/v2")
        try await screen.tap(text("Create Token"))
        try await screen.tap(text("Copy Token"))
        XCTAssertFalse(try XCTUnwrap(UIPasteboard.general.string).isEmpty)
        try await screen.tap(text("Done"))
        try await wait("the list") { model.snapshot.organizations.first?.hasProvisioning == true }
        try await screen.waitUntilClosed()
        try await screen.tap(text("Set up the list of people"))
        try await screen.tap(text("Turn Off"))
        try await wait("the end of the list") { model.snapshot.organizations.first?.hasProvisioning == false }
    }

    func testALoginIsEnoughWithAKeyServer() async throws {
        let owner = openOther(try register("ada", in: path("ada")))
        let (id, _) = try await organization(of: owner, keyServer: keyServer)
        let link = try await owner.perform { try $0.invite(id: id, note: "Ben") }

        for isNew in [true, false] {
            let model = newModel()
            let screen = try show(RootView(), for: model)
            try await screen.tap(text("Set Up with Your Organization"))
            try await screen.type("vault-invite:x", into: text("Invitation Link"))
            try await screen.tap(text("Continue"))
            try await screen.waitFor(VaultError.InvalidLink(message: "").userMessage)
            try await screen.type(link, into: text("Invitation Link"))
            try await screen.tap(text("Continue"))
            // Whoever wrote the link has chosen these.
            for address in [server, issuer, keyServer] { try await screen.waitFor(address) }
            try await screen.tap(text("Log In"))
            try await screen.waitFor(text("New Password for This Mac"))
            try await screen.assertDisabled(text("Continue"))
            try await screen.type(Self.newPassword, into: text("New Password for This Mac"))
            try await screen.type(Self.newPassword, into: text("Repeat Password"))
            try await screen.tap(text("Continue"))
            try await wait("the account") { model.isUnlocked }
            XCTAssertEqual(model.session?.email(), user)
            XCTAssertTrue(model.snapshot.isManaged)
            if isNew {
                try await wait("the invitation") { model.sheet != nil }
                try await screen.tap(text("Cancel"))
                try await screen.waitUntilClosed()
            }
            screen.close()
            model.lock()
            try await model.removeLockedAccount()
        }
    }
}
