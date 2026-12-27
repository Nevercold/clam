import SwiftUI
import XCTest

@testable import VaultApp

final class OrganizationViewTests: ViewTests {
    private func openSettings(for model: AppModel) throws -> Screen {
        try show(SettingsView(path: [.organizations]), for: model)
    }

    func testJoiningAndRoles() async throws {
        let model = try openModel()
        let screen = try openSettings(for: model)
        try await screen.tap(text("New Organization…"))
        try await screen.type("Example", into: text("Name"))
        try await screen.tap(text("Create"))
        try await screen.tap(text("Manage \("Example")"))
        try await screen.tap(text("Invite Person…"))
        try await screen.type("Ben", into: text("Name"))
        try await screen.tap(text("Create Link"))
        try await screen.tap(text("Copy Link"))
        let link = try XCTUnwrap(UIPasteboard.general.string)
        XCTAssertTrue(link.hasPrefix("vault-invite:"))
        try await screen.tap(text("Done"))

        let ben = openOther(try register("ben", in: path("ben")))
        let email = try XCTUnwrap(ben.session?.email())
        let guest = try openSettings(for: ben)
        try await guest.tap(text("Join Organization…"))
        try await guest.type("vault-invite:x", into: text("Invitation Link"))
        try await guest.tap(text("Continue"))
        try await guest.waitFor(VaultError.InvalidLink(message: "").userMessage)
        try await guest.type(link, into: text("Invitation Link"))
        try await guest.tap(text("Continue"))
        try await guest.tap(text("Ask to Join"))
        try await guest.waitFor(text("An admin has to accept you"))

        await model.syncAndWait()
        try await screen.tap(text("Accept \(email)"))
        try await screen.answer(text("Accept"))
        var organization: Organization? { model.snapshot.organizations.first }
        try await wait("the member") { organization?.members.count == 2 }
        await ben.syncAndWait()
        try await guest.waitFor(text("Member"))

        // The address is from the server, so the fingerprint is shown.
        try await screen.choose(text("Admin"), from: email)
        try await screen.answer(text("Make Admin"))
        try await wait("the role") { organization?.members.first { !$0.isSelf }?.role == .admin }
        try await screen.choose(text("Owner"), from: email)
        try await screen.answer(text("Cancel"))
        XCTAssertEqual(organization?.members.first { !$0.isSelf }?.role, .admin)
        try await screen.choose(text("Member"), from: email)
        try await wait("the role") { organization?.members.first { !$0.isSelf }?.role == .member }

        try await screen.tap(text("Compare Fingerprint with \(email)"))
        try await screen.tap(text("Both fingerprints match"))
        try await screen.tap(text("Add Contact"))
        try await screen.waitFor(text("Fingerprint compared"))

        await ben.syncAndWait()
        try await guest.tap(text("Manage \("Example")"))
        try await guest.tap(text("Leave Organization…"))
        try await guest.answer(text("Leave"))
        try await wait("the organization to go") { ben.snapshot.organizations.isEmpty }
    }

    func testManaging() async throws {
        let model = try openModel()
        let id = try await model.perform { session in
            let id = try session.createOrganization(name: "Example")
            _ = try session.invite(id: id, note: "Cleo")
            return id
        }
        var organization: Organization? { model.snapshot.organizations.first }
        let screen = try show(OrganizationView(id: id), for: model)
        try await screen.waitFor("Cleo")
        try await screen.tap(text("Cancel Invitation"))
        try await screen.waitUntilGone("Cleo")
        let allows = organization?.allowExport
        try await screen.tap(text("Members Can Export Vaults"))
        try await wait("the setting") { organization?.allowExport != allows }

        try await screen.tap(text("Rename Organization…"))
        try await screen.type("Other", into: text("Name"))
        try await screen.tap(text("Rename"))
        try await wait("the name") { organization?.name == "Other" }

        try await screen.tap(text("Set up single sign-on"))
        try await screen.assertDisabled(text("Save"))
        try await screen.type("127.0.0.1:1", into: text("Issuer"))
        try await screen.type("vault", into: text("Client ID"))
        try await screen.choose(text("8 Hours"), from: text("New Login After"))
        try await screen.tap(text("Save"))
        // Nothing answers there, so nobody gets locked out.
        _ = try await screen.wait(for: "the error") {
            screen.labels.first { $0.hasSuffix(".") && $0.contains("127.0.0.1") } ?? screen.labels.first { $0.contains(": ") }
        }
        XCTAssertNil(organization?.identityProvider)
        try await screen.tap(text("Cancel"))

        try await screen.tap(text("Delete Organization…"))
        try await screen.type("wrong password", into: text("Password"))
        try await screen.tap(text("Delete"))
        try await screen.waitFor(VaultError.WrongPassword(message: "").userMessage)
        try await screen.type(Self.password, into: text("Password"))
        try await screen.tap(text("Delete"))
        try await wait("the organization to go") { model.snapshot.organizations.isEmpty }
    }

    /// Only the app is told that there are two histories. The server is honest,
    /// so everything else works.
    func testContradictions() async throws {
        let model = try openModel()
        let ben = try register("ben", in: path("ben"))
        let id = try await model.perform { try $0.createOrganization(name: "Example") }
        let link = try await model.perform { try $0.invite(id: id, note: "Ben") }
        try ben.joinOrganization(link: link, token: nil)
        await model.syncAndWait()
        let request = try XCTUnwrap(model.snapshot.organizations.first?.requests.first)
        try await model.perform {
            try $0.acceptRequest(id: id, invitationId: request.invitationId, fingerprint: request.fingerprint)
        }
        func contradict() {
            model.snapshot.organizations[0].isDiverged = true
            model.snapshot.organizations[0].isAvailable = false
        }

        await model.syncAndWait()
        let screen = try show(OrganizationView(id: id), for: model)
        contradict()
        try await screen.waitFor(request.fingerprint)
        try await screen.tap(text("Replace Keys…"))
        try await screen.answer(text("Replace Keys"))
        try await wait("the new keys") { model.snapshot.organizations.first?.isDiverged == false }
        await model.syncAndWait()
        contradict()
        try await screen.tap(text("Remove \(ben.email())"))
        try await screen.answer(text("Remove"))
        try await wait("the member to go") { model.snapshot.organizations.first?.members.count == 1 }
        screen.close()

        // The view syncs as well, maybe only after the first one of these.
        await model.syncAndWait()
        await model.syncAndWait()
        contradict()
        let list = try openSettings(for: model)
        try await list.waitFor(text("Manage \("Example")"))
        try await list.waitFor(text("The server contradicts what this device knows. If this stays, ask an admin for help."))
        try await list.tap(text("Remove \("Example")"))
        try await list.answer(text("Cancel"))
        XCTAssertEqual(model.snapshot.organizations.count, 1)
    }

    func testVaultsOfOrganizations() async throws {
        let model = try openModel()
        let ben = try register("ben", in: path("ben"))
        let id = try await model.perform { try $0.createOrganization(name: "Example") }
        let link = try await model.perform { try $0.invite(id: id, note: "Ben") }
        try ben.joinOrganization(link: link, token: nil)
        await model.syncAndWait()
        let main = try show(RootView(), for: model)
        try await main.waitFor(text("\(ben.email()) wants to join “\("Example")”"))
        let request = try XCTUnwrap(model.snapshot.organizations.first?.requests.first)
        try await model.perform {
            try $0.acceptRequest(id: id, invitationId: request.invitationId, fingerprint: request.fingerprint)
        }
        let user = try XCTUnwrap(model.snapshot.organizations.first?.members.first { !$0.isSelf }?.userId)

        model.sheet = .newVault
        try await main.type("Servers", into: text("Name"))
        try await main.choose("Example", from: text("Belongs To"))
        try await main.tap(text("Create"))
        try await wait("the vault") { model.openVault?.organizationId == id }
        try await main.waitUntilClosed()
        let vault = try XCTUnwrap(model.openVault)
        model.sheet = .members(vault)
        try await main.tap(text("Add \(ben.email())"))
        try await wait("the member") { model.vault(vault.id)?.members.count == 2 }

        // An owner can get access to the vaults of admins.
        try await model.perform {
            try $0.setOrganizationRole(id: id, userId: user, fingerprint: request.fingerprint, role: .admin)
        }
        _ = try ben.sync()
        _ = try ben.createOrganizationVault(id: id, name: "Offices")
        _ = try ben.sync()
        await model.syncAndWait()
        let screen = try show(OrganizationView(id: id), for: model)
        try await screen.tap(text("Get access to \("Offices")"))
        try await screen.answer(text("Get Access"))
        try await wait("the vault") { model.snapshot.vaults.contains { $0.name == "Offices" } }
        try await screen.tap(text("Remove \(ben.email())"))
        try await screen.answer(text("Remove"))
        try await wait("the member to go") { model.snapshot.organizations.first?.members.count == 1 }
    }
}
