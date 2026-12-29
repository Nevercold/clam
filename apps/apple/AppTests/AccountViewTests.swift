import SwiftUI
import XCTest

@testable import VaultApp

/// Welcome screen, locking, settings and new devices.
final class AccountViewTests: ViewTests {
    override func setUp() async throws {
        try await super.setUp()
        // The server limits how often one can sign in within a minute.
        try await Task.sleep(for: .seconds(4))
    }

    private func saveKit(on screen: Screen) async throws {
        try await screen.waitFor(text("Save Your Emergency Kit"))
        try await screen.assertDisabled(text("Continue"))
        try await screen.tap(text("I saved the kit in a safe place"))
        try await screen.tap(text("Continue"))
    }

    func testRegistering() async throws {
        let model = newModel()
        let screen = try show(RootView(), for: model)
        try await screen.tap(text("Create Account"))
        try await screen.type(server, into: text("Server"))
        let email = "ada.\(UUID().uuidString.lowercased())@example.org"
        try await screen.type(email, into: text("Email"))
        try await screen.type("short", into: text("New Master Password"))
        try await screen.assertDisabled(text("Continue"))
        try await screen.type(Self.password, into: text("New Master Password"))
        try await screen.type("something else", into: text("Repeat Password"))
        try await screen.waitFor(text("Repeat the same password."))
        try await screen.type(Self.password, into: text("Repeat Password"))
        try await screen.tap(text("Access Header"))
        try await screen.type("Host", into: text("Header Name"))
        try await screen.type("secret", into: text("Header Value"))
        try await screen.tap(text("Continue"))
        try await saveKit(on: screen)
        try await screen.waitFor(VaultError.InvalidHeader(message: "").userMessage)
        try await screen.type("X-Access", into: text("Header Name"))
        try await screen.tap(text("Continue"))
        try await saveKit(on: screen)
        try await wait("the account") { model.isUnlocked }
        XCTAssertEqual(model.session?.email(), email)
        XCTAssertEqual(model.session?.accessHeader(), AccessHeader(name: "X-Access", value: "secret"))
    }

    func testSigningInAndRecovering() async throws {
        let account = try register("ada", in: path("other"))
        let model = newModel()
        let screen = try show(RootView(), for: model)
        try await screen.tap(text("Sign In"))
        try await screen.type(server, into: text("Server"))
        try await screen.type(account.email(), into: text("Email"))
        try await screen.type("wrong password", into: text("Master Password"))
        try await screen.type("A3-WRONG", into: text("Secret Key"))
        try await screen.assertDisabled(text("Sign In"))
        try await screen.type(account.secretKey(), into: text("Secret Key"))
        try await screen.tap(text("Sign In"))
        try await screen.waitFor(VaultError.WrongPassword(message: "").userMessage)
        XCTAssertFalse(model.isUnlocked)

        try await screen.type(Self.password, into: text("Master Password"))
        try await screen.tap(text("Sign In"))
        try await wait("the account") { model.isUnlocked }
        XCTAssertEqual(model.session?.email(), account.email())
        XCTAssertEqual(model.snapshot.fingerprint, account.snapshot().fingerprint)
    }

    func testForgottenPassword() async throws {
        let kit = try newEmergencyKit()
        let email = "ada.\(UUID().uuidString.lowercased())@example.org"
        let account = Account(server: server, email: email, password: Self.password)
        let model = newModel()
        model.open(
            try Session.register(directory: model.directory, account: account, kind: .master, kit: kit, invite: nil))
        let fingerprint = model.snapshot.fingerprint
        model.lock(byUser: true)
        let screen = try show(RootView(), for: model)
        try await screen.assertDisabled(text("Unlock"))
        try await screen.type("wrong password", into: text("Password"))
        try await screen.tap(text("Unlock"))
        try await screen.waitFor(VaultError.WrongPassword(message: "").userMessage)
        try await screen.tap(text("Forgot Password?"))
        try await screen.answer(text("Remove"))

        try await screen.tap(text("Sign In"))
        try await screen.tap(text("Forgot Password?"))
        try await screen.waitFor(text("Recovery Key"))
        try await screen.waitUntilGone(text("Forgot Password?"))
        try await screen.type(server, into: text("Server"))
        try await screen.type(email, into: text("Email"))
        try await screen.type(kit.recoveryKey, into: text("Recovery Key"))
        try await screen.tap(text("Separate Password on Each Device"))
        try await screen.type(Self.newPassword, into: text("New Password for This Mac"))
        try await screen.type(Self.newPassword, into: text("Repeat Password"))
        try await screen.tap(text("Continue"))
        try await saveKit(on: screen)
        try await wait("the account") { model.isUnlocked }
        XCTAssertEqual(model.snapshot.passwordKind, .device)
        XCTAssertEqual(model.snapshot.fingerprint, fingerprint)
    }

    func testUnlocking() async throws {
        let model = try openModel()
        model.lock(byUser: true)
        let screen = try show(RootView(), for: model)
        try await screen.type(Self.password, into: text("Password"))
        try await screen.tap(text("Unlock"))
        try await wait("the items") { model.isUnlocked }
        try await screen.waitFor(text("No Items"))
    }

    // MARK: Settings

    private func openSettings(_ tab: SettingsTab, for model: AppModel) throws -> Screen {
        try show(SettingsView(path: [tab]), for: model)
    }

    private func newPassword(on screen: Screen) async throws {
        try await screen.type(Self.password, into: text("Current Password"))
        try await screen.type(Self.newPassword, into: text("New Password"))
        try await screen.assertDisabled(text("Continue"))
        try await screen.type(Self.newPassword, into: text("Repeat Password"))
        try await screen.tap(text("Continue"))
    }

    func testChangingTheMasterPassword() async throws {
        let model = try openModel()
        let key = try XCTUnwrap(model.session?.secretKey())
        let screen = try openSettings(.account, for: model)
        try await screen.waitFor(try XCTUnwrap(model.session?.email()))
        XCTAssertNil(screen.find(key))
        try await screen.tap(text("Show Secret Key"))
        try await screen.waitFor(key)

        try await screen.tap(text("Change Master Password…"))
        try await newPassword(on: screen)
        try await saveKit(on: screen)
        try await screen.waitFor(text("Change Master Password…"))
        XCTAssertEqual(model.session?.secretKey(), key, "it only changes with the devices")
        model.lock()
        await assertWrongPassword { try await model.unlock(password: Self.password) }
        try await model.unlock(password: Self.newPassword)
    }

    func testChangingTheHeader() async throws {
        let model = try openModel()
        let screen = try openSettings(.account, for: model)
        try await screen.tap(text("Change Access Header"))
        try await screen.type("Bad Name", into: text("Header Name"))
        try await screen.type("secret", into: text("Header Value"))
        try await screen.tap(text("Save"))
        try await screen.waitFor(VaultError.InvalidHeader(message: "").userMessage)
        try await screen.type("X-Access", into: text("Header Name"))
        try await screen.tap(text("Save"))
        try await screen.waitUntilClosed()
        XCTAssertEqual(model.session?.accessHeader(), AccessHeader(name: "X-Access", value: "secret"))
        try await screen.waitFor("X-Access")
        await model.syncAndWait()
        XCTAssertEqual(model.syncState, .idle)
    }

    func testReplacingAllKeys() async throws {
        let model = try openModel()
        let fingerprint = model.snapshot.fingerprint
        let screen = try openSettings(.account, for: model)
        try await screen.tap(text("Replace All Keys…"))
        try await newPassword(on: screen)
        try await saveKit(on: screen)
        try await wait("new keys") { model.snapshot.fingerprint != fingerprint }
        try await screen.waitFor(model.snapshot.fingerprint)
    }

    func testPasswordsForEachDevice() async throws {
        let model = try openModel()
        let screen = try openSettings(.account, for: model)
        try await screen.tap(text("Use a Separate Password on Each Device…"))
        try await newPassword(on: screen)
        try await saveKit(on: screen)
        try await wait("the new kind") { model.snapshot.passwordKind == .device }

        try await screen.tap(text("Change Password for This Mac…"))
        try await screen.type(Self.newPassword, into: text("Current Password"))
        try await screen.type(Self.password, into: text("New Password"))
        try await screen.assertDisabled(text("Change"))
        try await screen.type(Self.password, into: text("Repeat Password"))
        try await screen.tap(text("Change"))
        try await screen.waitFor(text("Use a Master Password…"))
        model.lock()
        try await screen.waitFor(text("Clam Is Locked"))
        try await model.unlock(password: Self.password)
    }

    func testRemovingTheAccount() async throws {
        let model = try openModel()
        let screen = try openSettings(.account, for: model)
        try await screen.tap(text("Delete Account…"))
        try await screen.type("wrong password", into: text("Password"))
        try await screen.tap(text("Delete"))
        try await screen.waitFor(VaultError.WrongPassword(message: "").userMessage)
        try await screen.tap(text("Cancel"))
        XCTAssertTrue(model.isUnlocked)
        try await screen.tap(text("Remove Account from This Mac…"))
        try await screen.answer(text("Remove"))
        try await wait("the account to go") { !model.isUnlocked }
        XCTAssertFalse(try accountExists(directory: model.directory))
    }

    func testRemovingDevices() async throws {
        let model = try openModel()
        let session = try XCTUnwrap(model.session)
        let account = Account(server: server, email: session.email(), password: Self.password)
        let other = try Session.signIn(directory: path("other"), account: account, secretKey: session.secretKey())
        await model.syncAndWait()
        XCTAssertEqual(model.snapshot.devices.count, 2)
        let screen = try openSettings(.devices, for: model)
        let code = try await model.perform { try $0.deviceCode() }
        try await screen.waitFor(text("Device Code"))
        XCTAssertEqual(code.split(separator: "-").count, 8)
        try await screen.tap(text("Remove…"))
        try await screen.type(Self.password, into: text("Password"))
        try await screen.tap(text("Continue"))
        try await saveKit(on: screen)
        try await wait("the device to go") { model.snapshot.devices.count == 1 }
        XCTAssertThrowsError(try other.sync())
    }

    func testOldServersAreNoticed() async throws {
        let model = try openModel()
        await model.syncAndWait()
        try await wait("the version") { model.serverVersion != nil }
        let screen = try openSettings(.account, for: model)
        try await screen.waitFor(text("Server Version"))
        XCTAssertNil(screen.find(text("How to Update")))
        model.serverVersion = ServerVersion(version: "0.0.9", update: .available)
        try await screen.waitFor(text("There is a newer version of the server."))
        try await screen.waitFor(text("How to Update"))
        model.serverVersion = ServerVersion(version: "0.0.1", update: .urgent)
        try await screen.waitFor(text("This version of the server has known security problems."))
        screen.close()

        let main = try show(RootView(), for: model)
        try await main.tap(text("Your server needs a security update"))
        XCTAssertEqual(model.sheet?.id, "settings")
    }

    func testAbout() async throws {
        let model = newModel()
        let screen = try openSettings(.about, for: model)
        try await screen.waitFor(text("Source Code"))
        try await screen.waitFor(text("Legal Notice"))
        XCTAssertTrue(AppInfo.version.contains("("))
        try await screen.tap(text("Acknowledgements"))
        let all = Acknowledgements.load()
        XCTAssertGreaterThan(all.packages.count, 50)
        XCTAssertTrue(all.packages.allSatisfy { !all.text(of: $0).isEmpty && !$0.license.isEmpty })
        let first = try XCTUnwrap(all.packages.first)
        try await screen.tap(first.name)
        try await screen.waitFor(try XCTUnwrap(first.url))
    }

    func testSecuritySettings() async throws {
        let model = try openModel()
        let screen = try openSettings(.security, for: model)
        defer { UserDefaults.standard.removeObject(forKey: AutoLock.minutesKey) }
        try await screen.choose(text("1 Hour"), from: text("Lock When Unused For"))
        XCTAssertEqual(UserDefaults.standard.integer(forKey: AutoLock.minutesKey), 60)
    }

    func testNewDevices() async throws {
        approveEverything()
        let old = openOther(try register("ada", in: path("old")))
        let offer = try show(AddDeviceView(), for: old)
        try await offer.waitFor(text("QR code for the new device"))
        let code = try await offer.wait(for: "the code") {
            offer.labels.lazy.compactMap { $0.firstMatch(of: /([A-Z0-9]{4}-){3}[A-Z0-9]{4}/) }.first
                .map { String($0.output.0) }
        }

        let model = newModel()
        let screen = try show(RootView(), for: model)
        try await screen.tap(text("Set Up with Another Device"))
        try await screen.type(server, into: text("Server"))
        try await screen.type("0000-0000-0000-0000", into: text("Code"))
        try await screen.tap(text("Continue"))
        let wrong = [
            text("This code is wrong or has expired. Get a new one on your other device."),
            text("This code contains a typo."),
        ]
        _ = try await screen.wait(for: "the error") { wrong.compactMap(screen.find).first }

        try await screen.type(code, into: text("Code"))
        try await screen.tap(text("Continue"))
        let digits = /([0-9] ){5}[0-9]/
        let number = try await screen.wait(for: "the number") {
            screen.labels.first { $0.wholeMatch(of: digits) != nil }
        }
        try await offer.waitFor(number)
        try await screen.assertDisabled(text("Numbers Match"))
        try await offer.tap(text("Numbers Match"))
        try await offer.waitFor(text("Device Confirmed"))
        try await screen.waitFor(try XCTUnwrap(old.session?.email()))
        try await screen.tap(text("Numbers Match"))
        try await screen.type(Self.password, into: text("Master Password"))
        try await screen.tap(text("Continue"))
        try await wait("the account") { model.isUnlocked }
        XCTAssertEqual(model.snapshot.fingerprint, old.snapshot.fingerprint)
    }

    func testReconnecting() async throws {
        let model = try openModel()
        let screen = try show(ReconnectView(), for: model)
        try await screen.type("wrong password", into: text("Password"))
        try await screen.tap(text("Sign In"))
        try await screen.waitFor(VaultError.WrongPassword(message: "").userMessage)
        try await screen.type(Self.password, into: text("Password"))
        try await screen.tap(text("Sign In"))
        try await wait("the sync") { model.syncState == .idle }
    }
}
