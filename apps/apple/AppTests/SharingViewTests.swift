import SwiftUI
import XCTest

@testable import VaultApp

/// Contacts, members and emergency access.
final class SharingViewTests: ViewTests {
    func testContactsAreCompared() async throws {
        let model = try openModel()
        let ben = try register("ben", in: path("ben"))
        model.sheet = .addContact
        let screen = try show(RootView(), for: model)
        try await screen.type("nobody@example.org", into: text("Email"))
        try await screen.tap(text("Continue"))
        try await screen.waitFor(text("There is no account with this email address on your server."))
        try await screen.type(ben.email(), into: text("Email"))
        try await screen.tap(text("Continue"))
        try await screen.waitFor(ben.snapshot().fingerprint)
        try await screen.waitFor(model.snapshot.fingerprint)
        try await screen.assertDisabled(text("Add Contact"))
        try await screen.tap(text("Both fingerprints match"))
        try await screen.tap(text("Add Contact"))
        try await wait("the contact") { model.snapshot.contacts.map(\.email) == [ben.email()] }

        // Ben has new keys. Nobody gets anything for them without another look.
        try await model.perform {
            try $0.shareVault(id: $0.createVault(name: "Family"), email: ben.email(), role: .read)
        }
        try patiently { try ben.replaceIdentity(old: Self.password, new: Self.newPassword, kit: newEmergencyKit()) }
        await model.syncAndWait()
        try await screen.tap(text("\(ben.email()) has a new fingerprint"))
        try await screen.assertDisabled(text("Confirm"))
        try await screen.tap(text("Both fingerprints match"))
        try await screen.tap(text("Confirm"))
        let new = ben.snapshot().fingerprint
        try await wait("the new keys") { model.snapshot.contacts.map(\.fingerprint) == [new] }
    }

    func testMembersOfAVault() async throws {
        let model = try openModel()
        let ben = try register("ben", in: path("ben"))
        try introduce(try XCTUnwrap(model.session), ben)
        let id = try await model.perform { try $0.createVault(name: "Family") }
        model.sheet = .members(try XCTUnwrap(model.vault(id)))
        let screen = try show(RootView(), for: model)
        try await screen.tap(text("Add \(ben.email())"))
        try await wait("the member") { model.vault(id)?.members.count == 2 }
        XCTAssertEqual(model.vault(id)?.members.first { !$0.isSelf }?.role, .read)
        try await screen.choose(text("Can Edit"), from: ben.email())
        try await wait("the role") { model.vault(id)?.members.first { !$0.isSelf }?.role == .write }
        _ = try ben.sync()
        XCTAssertEqual(ben.snapshot().vaults.first { $0.id == id }?.role, .write)

        try await screen.tap(text("Remove \(ben.email())"))
        try await screen.answer(text("Cancel"))
        XCTAssertEqual(model.vault(id)?.members.count, 2)
        try await screen.tap(text("Remove \(ben.email())"))
        try await screen.answer(text("Remove"))
        try await wait("the member to go") { model.vault(id)?.members.count == 1 }
        try await screen.tap(text("Done"))
        try await screen.waitUntilClosed()
    }

    func testVaultNames() async throws {
        let model = try openModel()
        model.sheet = .newVault
        let screen = try show(RootView(), for: model)
        try await screen.assertDisabled(text("Create"))
        try await screen.type(" Family ", into: text("Name"))
        try await screen.tap(text("Create"))
        try await wait("the vault") { model.openVault?.name == "Family" }
        try await screen.waitUntilClosed()
        model.sheet = .renameVault(try XCTUnwrap(model.openVault))
        try await screen.type("Friends", into: text("Name"))
        try await screen.tap(text("Rename"))
        try await wait("the name") { model.openVault?.name == "Friends" }
    }

    func testEmergencyAccess() async throws {
        let model = try openModel()
        let ben = try register("ben", in: path("ben"))
        try introduce(try XCTUnwrap(model.session), ben)
        await model.syncAndWait()
        let home = try XCTUnwrap(model.snapshot.vaults.first)
        let screen = try show(SettingsView(path: [.emergency]), for: model)
        try await screen.tap(text("Add Emergency Contact…"))
        try await screen.assertDisabled(text("Add"))
        try await screen.choose(ben.email(), from: text("Contact"))
        try await screen.choose(EmergencyContactForm.title(days: 0), from: text("Waiting Period"))
        try await screen.tap(home.title)
        try await screen.tap(text("Add"))
        try await wait("the contact") { model.snapshot.emergencyContacts.map(\.days) == [0] }

        let other = openOther(ben)
        await other.syncAndWait()
        let ada = try XCTUnwrap(model.session?.email())
        let trusted = try show(SettingsView(path: [.emergency]), for: other)
        try await trusted.waitFor(ada)
        try await trusted.tap(text("Ask for Access"))
        try await trusted.tap(text("Copy Items"))
        try await trusted.answer("OK")
        XCTAssertEqual(other.snapshot.vaults.count, 2)

        await model.syncAndWait()
        try await screen.waitFor(text("Has access"))
        try await screen.tap(text("Refuse"))
        try await screen.waitUntilGone(text("Has access"))
        try await screen.choose(text("Edit…"), from: ben.email())
        try await screen.choose(EmergencyContactForm.title(days: 30), from: text("Waiting Period"))
        try await screen.tap(text("Save"))
        try await wait("the new period") { model.snapshot.emergencyContacts.map(\.days) == [30] }
        await other.syncAndWait()
        try await trusted.tap(text("Ask for Access"))
        try await wait("the request") { other.snapshot.emergencyOffers.first?.availableAt != nil }
        XCTAssertEqual(other.snapshot.emergencyOffers.first?.isAvailable, false)
        await model.syncAndWait()
        let main = try show(RootView(), for: model)
        try await main.waitFor(text("\(ben.email()) asks for emergency access"))

        try await screen.choose(text("Remove…"), from: text("More"))
        try await screen.answer(text("Remove"))
        try await wait("the contact to go") { model.snapshot.emergencyContacts.isEmpty }
    }
}
