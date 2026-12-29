import Network
import PDFKit
import SwiftUI
import XCTest

@testable import VaultApp

final class ItemViewTests: ViewTests {
    private let settings = "otpauth://totp/Shop:ada?secret=GEZDGNBVGY3TQOJQ"

    private func addLogin(_ title: String, _ texts: [String: String] = [:], to model: AppModel) async throws -> VaultItem {
        var draft = ItemDraft(kind: .login, vaultId: model.vaultForNewItems)
        draft.title = title
        draft.texts = texts
        draft.urls[0].url = "https://\(title.lowercased()).example"
        try await model.save(draft)
        return try XCTUnwrap(model.selectedItem)
    }

    func testCreatingAndUsingALogin() async throws {
        let model = try openModel()
        let screen = try show(RootView(), for: model)
        try await screen.tap(text("New Login"))
        try await screen.assertDisabled(text("Save"))
        try await screen.type("Router", into: text("Title"))
        try await screen.type("ada", into: text("Username"))
        try await screen.type("0189", into: text("One-Time Code"))
        try await screen.waitFor(text("Scan the QR code of the website, or enter its setup key."))
        try await screen.assertDisabled(text("Save"))
        try await screen.type("GEZDGNBVGY3TQOJQ", into: text("One-Time Code"))
        try await screen.tap(text("Generate Password"))
        try await screen.waitFor(text("Try Another"))
        try await screen.tap(text("Use Password"))
        try await screen.type("router.example", into: "https://example.org")
        try await screen.tap(text("Add Field"))
        try await screen.type("PIN", into: text("Label"))
        try await screen.tap(text("Hide Value"))
        try await screen.type("0042", into: text("Value"))
        for folder in ["Home", "Work/Network"] {
            try await screen.choose(text("New Folder…"), from: text("Folders"))
            try await screen.type(folder, into: text("Name"))
            try await screen.answer(text("Create"))
        }
        try await screen.tap(text("Save"))
        try await wait("the login") { model.sheet == nil && model.selectedItem != nil }
        let item = try XCTUnwrap(model.selectedItem)
        let password = try XCTUnwrap(item.text("password"))
        XCTAssertTrue(isStrongPassword(password: password, email: ""))
        XCTAssertEqual(item.urls, ["router.example"])
        XCTAssertEqual(item.folders, ["Home", "Work/Network"])

        XCTAssertNil(screen.find(password))
        try await screen.tap(text("Show \("PIN")"))
        try await screen.waitFor("0042")
        try await screen.tap(text("Show \(text("Password"))"))
        try await screen.waitFor(password)
        try await screen.tap(text("Copy \(text("Password"))"))
        XCTAssertEqual(UIPasteboard.general.string, password)
        try await screen.tap(text("Copy \(text("One-Time Code"))"))
        XCTAssertEqual(UIPasteboard.general.string?.count, 6)
        try await screen.waitFor("Home · Work/Network")

        try await screen.tap(text("Edit"))
        try await screen.tap(text("Remove Website"))
        try await screen.tap(text("Remove Field"))
        try await screen.type("Two lines", into: text("Notes"))
        try await screen.tap(text("Save"))
        try await wait("the change") { model.selectedItem?.text("notes") == "Two lines" }
        XCTAssertEqual(model.selectedItem?.urls, [])
        XCTAssertNil(screen.find("PIN"))
    }

    func testGenerator() async throws {
        let keys = ["generatorWords", "generatorLetters", "generatorDigits", "generatorSymbols"]
        for key in keys { UserDefaults.standard.removeObject(forKey: key) }
        addTeardownBlock { for key in keys { UserDefaults.standard.removeObject(forKey: key) } }
        let model = newModel()
        var used: [String] = []
        let screen = try show(GeneratorView { used.append($0) }, for: model)
        try await screen.tap(text("Use Password"))
        XCTAssertEqual(used.last?.count, 20)
        try await screen.tap(text("Letters"))
        try await screen.tap(text("Symbols"))
        try await screen.assertDisabled(text("Digits"))
        try await screen.tap(text("Try Another"))
        try await screen.tap(text("Use Password"))
        XCTAssertEqual(used.last?.allSatisfy(\.isNumber), true)
        try await screen.tap(text("Words"))
        try await screen.waitFor(text("\(6) words"))
        try await screen.tap(text("Use Password"))
        XCTAssertEqual(used.last?.contains(/^\p{L}+[^\p{L}]/), true)
        XCTAssertEqual(Set(used).count, 3)
    }

    func testOtherKinds() async throws {
        let model = try openModel()
        let vault = try await model.perform { try $0.createVault(name: "Family") }
        let screen = try show(RootView(), for: model)
        model.newItem(.card)
        try await screen.type("Bank", into: text("Title"))
        try await screen.choose("Family", from: text("Vault"))
        try await screen.type("4111", into: text("Number"))
        try await screen.tap(text("Save"))
        try await wait("the card") { model.snapshot.items.contains { $0.itemKind == .card } }
        XCTAssertEqual(model.snapshot.items.first?.vaultId, vault)
        try await screen.waitUntilGone(text("New Card"))
        model.newItem(.sshKey)
        try await screen.type("Server", into: text("Title"))
        try await screen.type("ssh-ed25519 AAAA", into: text("Public Key"))
        try await screen.tap(text("Save"))
        try await wait("the key") { model.snapshot.items.count == 2 }
        model.selection = nil
        for (place, title) in [(Place.kind(.card), "Bank"), (.kind(.sshKey), "Server"), (.vault(vault), "Bank")] {
            model.place = place
            try await screen.waitFor(title)
        }
        model.place = .deleted
        try await screen.waitFor(text("No Deleted Items"))
    }

    func testAttachments() async throws {
        let model = try openModel()
        _ = try await addLogin("Router", to: model)
        let file = URL(filePath: path("notes.txt"))
        try Data("contents".utf8).write(to: file)
        let screen = try show(RootView(), for: model)
        try await screen.tap(text("Add File…"))
        try await screen.pick([file])
        try await wait("the file") { model.selectedItem?.attachments.map(\.fileName) == ["notes.txt"] }
        try await screen.tap(text("Open “\("notes.txt")”"))
        let previews = AppModel.previews
        try await wait("the preview") {
            FileManager.default.enumerator(at: previews, includingPropertiesForKeys: nil)?
                .contains { ($0 as? URL)?.lastPathComponent == "notes.txt" } == true
        }
        model.lock()
        XCTAssertFalse(FileManager.default.fileExists(atPath: previews.path(percentEncoded: false)))
    }

    func testImportAndExport() async throws {
        let model = try openModel()
        _ = try await addLogin("Router", ["password": "hunter2"], to: model)
        model.sheet = .export
        let screen = try show(RootView(), for: model)
        try await screen.type("short", into: text("Password"))
        try await screen.assertDisabled(text("Export…"))
        try await screen.tap(text("Cancel"))
        try await screen.waitUntilClosed()

        let files = try await model.perform {
            [try $0.exportItems(password: nil), try $0.exportItems(password: ServerTests.newPassword)]
        }
        for (number, contents) in files.enumerated() {
            let file = URL(filePath: path("export \(number)"))
            try contents.write(to: file)
            model.isImporting = true
            try await screen.pick([file])
            if number == 1 {
                try await screen.answer(text("Cancel"))
                XCTAssertEqual(model.snapshot.items.count, 2)
            } else {
                try await screen.answer("OK")
                XCTAssertEqual(model.snapshot.items.count, 2)
            }
        }
    }

    func testCodesFromLinks() async throws {
        let model = try openModel()
        _ = try await addLogin("Shop", ["username": "ada"], to: model)
        _ = try await addLogin("Bank", ["totp": "GEZDGNBVGY3TQOJQ"], to: model)
        let link = try XCTUnwrap(URL(string: settings))
        let screen = try show(RootView(), for: model)
        model.open(link)
        try await screen.waitFor(text("Suggestions"))
        try await screen.tap("Bank")
        try await screen.answer(text("Cancel"))
        try await screen.type("nothing", into: text("Search All Logins"))
        try await screen.waitFor(text("No Matching Logins"))
        try await screen.type("", into: text("Search All Logins"))
        try await screen.tap("Shop, ada")
        try await screen.tap(text("Save"))
        try await wait("the code") { model.snapshot.items.first { $0.title == "Shop" }?.text("totp") == settings }

        try await screen.waitUntilClosed()
        model.open(link)
        try await screen.tap(text("New Login"))
        try await screen.waitFor(text("Title"))
        guard case .editor(let draft) = model.sheet else { return XCTFail("no editor") }
        XCTAssertEqual([draft.title, draft.texts["username"], draft.texts["totp"]], ["Shop", "ada", settings])
    }

    func testRemovingPasskeysAndScanning() async throws {
        let model = try openModel()
        let passkey = Field(
            name: "passkey.1",
            value: .passkey(
                credentialId: Data([1]), rpId: "shop.example", userName: "ada", userHandle: Data([2]), createdAt: 1))
        let old = VaultItem(
            id: "1", vaultId: model.vaultForNewItems, kind: "login", title: "Shop", fields: [passkey], deletedAt: nil)
        let screen = try show(ItemEditor(draft: ItemDraft(old)), for: model)
        try await screen.waitFor(text("You can’t sign in with a passkey after you have removed it."))
        try await screen.tap(text("Remove Passkey"))
        try await screen.waitUntilGone(text("Remove Passkey"))

        UIPasteboard.general.string = settings
        try await screen.choose(text("Scan Picture on Clipboard"), from: text("Scan QR Code"))
        try await screen.waitFor(text("There is no picture on the clipboard."))
        try await screen.choose(text("Scan with Camera"), from: text("Scan QR Code"))
        try await screen.waitFor(text("No Camera"))
        try await screen.tap(text("Cancel"))
        try await screen.waitUntilClosed()

        // The editor asks before it forgets that the passkey was removed.
        try await screen.tap(text("Cancel"))
        try await screen.answer(text("Keep Editing"))
        try await screen.waitFor(text("Save"))
        try await screen.tap(text("Cancel"))
        try await screen.answer(text("Discard"))
        try await screen.waitUntilClosed()
    }

    func testEmergencyKit() async throws {
        let kit = try newEmergencyKit()
        let account = Account(server: "https://vault.example", email: "ada@example.org", password: Self.password)
        func contents(_ kind: PasswordKind) throws -> String {
            let document = try PDFDocument(data: XCTUnwrap(KitPage.pdf(kit: kit, account: account, kind: kind)))
            XCTAssertEqual(document?.pageCount, 1)
            return try XCTUnwrap(document?.string).filter(\.isLetterOrDigit)
        }
        let (secret, recovery) = (kit.secretKey.filter(\.isLetterOrDigit), kit.recoveryKey.filter(\.isLetterOrDigit))
        let master = try contents(.master)
        for part in [secret, recovery, "adaexampleorg", "httpsvaultexample"] { XCTAssertTrue(master.contains(part)) }
        XCTAssertFalse(master.contains(Self.password.filter(\.isLetterOrDigit)))
        let local = try contents(.device)
        XCTAssertTrue(local.contains(recovery) && !local.contains(secret))

        var isDone = false
        let screen = try show(KitView(kit: kit, account: account, kind: .master) { isDone = true }, for: newModel())
        try await screen.assertDisabled(text("Continue"))
        try await screen.tap(text("Save as PDF…"))
        try await screen.pick([URL(filePath: path("kit.pdf"))])
        try await screen.assertDisabled(text("Continue"))
        XCTAssertFalse(isDone)
        try await screen.tap(text("I saved the kit in a safe place"))
        try await screen.tap(text("Continue"))
        XCTAssertTrue(isDone)
    }

    func testActionsForVaults() async throws {
        let model = try openModel()
        let id = try await model.perform { try $0.createVault(name: "Family") }
        let vault = try XCTUnwrap(model.vault(id))
        let screen = try show(VStack { VaultActions(vault: vault, model: model) }, for: model)
        try await screen.tap(text("Rename…"))
        guard case .renameVault(vault) = model.sheet else { return XCTFail("\(String(describing: model.sheet))") }
        try await screen.tap(text("Members…"))
        guard case .members(vault) = model.sheet else { return XCTFail("\(String(describing: model.sheet))") }
        try await screen.tap(text("Delete…"))
        XCTAssertEqual(model.vaultToDelete?.id, id)
        screen.close()

        let home = try XCTUnwrap(model.snapshot.vaults.first(where: \.isHome))
        let other = try show(VStack { VaultActions(vault: home, model: model) }, for: model)
        try await other.waitFor(text("Rename…"))
        XCTAssertNil(other.find(text("Delete…")), "nobody can delete the vault with their contacts")
    }

    func testVaultsInTheSidebar() async throws {
        let model = try openModel()
        let id = try await model.perform { try $0.createVault(name: "Family") }
        _ = try await addLogin("Router", to: model)
        let screen = try show(SidebarView(), for: model)
        for label in [text("All Items"), text("Logins"), "Family", text("Recently Deleted")] {
            try await screen.waitFor(label)
        }
        model.vaultToDelete = model.vault(id)
        try await screen.answer(text("Cancel"))
        model.vaultToDelete = model.vault(id)
        try await screen.answer(text("Delete"))
        try await screen.waitUntilGone("Family")
    }

    func testFoldersInTheSidebar() async throws {
        let model = try openModel()
        let router = try await addLogin("Router", to: model)
        let screen = try show(SidebarView(), for: model)
        try await screen.waitFor(text("Recently Deleted"))
        XCTAssertNil(screen.find(text("Folders")))
        model.set([router], in: "Home/Network", to: true)
        try await screen.waitFor("Home")
        XCTAssertNil(screen.find("Network"), "it is closed")
        try await screen.tap(text("Folders in “\("Home")”"))
        try await screen.waitFor("Network")
        model.folderToRename = "Home/Network"
        try await screen.type("Office", into: text("Name"))
        try await screen.answer(text("Rename"))
        try await screen.waitFor("Office")
        try await screen.waitUntilGone("Home")
        model.folderToDelete = "Office"
        try await screen.answer(text("Cancel"))
        model.folderToDelete = "Office"
        try await screen.answer(text("Delete"))
        try await screen.waitUntilGone("Office")
        screen.close()

        let actions = try show(VStack { FolderActions(folder: "Office", model: model) }, for: model)
        try await actions.tap(text("Rename…"))
        XCTAssertEqual(model.folderToRename, "Office")
        try await actions.tap(text("Delete…"))
        XCTAssertEqual(model.folderToDelete, "Office")
        actions.close()

        var changes: [String: Bool] = [:]
        let choices = FolderChoices(selection: ["Office"]) { changes[$0] = $1 } create: {
            changes["new"] = true
        }
        let menu = try show(Menu("Menu") { choices }, for: model)
        try await menu.choose("Office", from: "Menu")
        try await menu.choose(text("New Folder…"), from: "Menu")
        XCTAssertEqual(changes, ["Office": false, "new": true])
    }

    func testChoosingAnIcon() async throws {
        let model = try openModel()
        _ = try await addLogin("Router", to: model)
        model.editSelectedItem()
        let screen = try show(RootView(), for: model)
        try await screen.tap(text("Choose Icon"))
        try await screen.tap("cart")
        try await screen.tap(text("Blue"))
        try await screen.tap(text("Done"))
        try await screen.tap(text("Save"))
        try await wait("the icon") { model.selectedItem?.text("icon") == "cart blue" }
        let item = try XCTUnwrap(model.selectedItem)
        XCTAssertFalse(item.textNames.contains("icon"), "it is not shown as text")

        var icon = "cart blue"
        let binding = Binding { icon } set: { icon = $0 }
        let picker = try show(IconPicker(kind: .login, text: binding), for: model)
        try await picker.tap("wifi")
        XCTAssertEqual(icon, "wifi blue")
        try await picker.tap(text("Automatic"))
        XCTAssertEqual(icon, "")
        for icon in ["", "unknown", "unknown blue"] { XCTAssertNil(CustomIcon(icon)) }
        XCTAssertEqual(CustomIcon("star plaid"), CustomIcon(symbol: "star", color: nil))
        for symbol in CustomIcon.symbols { XCTAssertNotNil(UIImage(systemName: symbol), symbol) }
        for kind in ItemKind.allCases { XCTAssertTrue(CustomIcon.symbols.contains(kind.symbol)) }
        XCTAssertEqual(Set(IconColor.allCases.map { String(localized: $0.title) }).count, IconColor.allCases.count)
        XCTAssertEqual(Set(IconColor.allCases.map(\.color)).count, IconColor.allCases.count)
    }

    func testSelectingSeveralItems() async throws {
        let model = try openModel()
        for title in ["Router", "Bank"] { _ = try await addLogin(title, to: model) }
        let screen = try show(NavigationStack { ItemList() }, for: model)
        try await screen.tap(text("Select"))
        try await screen.waitFor(text("\(0) Selected"))
        try await screen.assertDisabled(text("Delete"))
        try await screen.tap(text("Select All"))
        try await screen.waitFor(text("\(2) Selected"))
        try await screen.tap(text("Deselect All"))
        try await screen.waitFor(text("\(0) Selected"))
        try await screen.tap(text("Select All"))
        try await screen.tap(text("Delete"))
        try await wait("the items to go") { model.visibleItems.isEmpty }
        try await screen.waitFor(text("Select"))
        XCTAssertTrue(model.selectedIds.isEmpty)

        model.place = .deleted
        try await screen.waitFor("Bank")
        try await screen.tap(text("Select"))
        try await screen.tap(text("Select All"))
        try await screen.tap(text("Restore"))
        try await wait("the items to come back") { model.visibleItems.isEmpty }
        model.place = .all
        try await screen.waitFor("Bank")
        try await screen.tap(text("Select"))
        try await screen.tap(text("Done"))
        try await screen.waitFor(text("Select"))
    }

    func testProblemsInTheSidebar() async throws {
        let model = try openModel()
        let id = try await model.perform { try $0.createVault(name: "Family") }
        _ = try await model.perform { try $0.createOrganization(name: "Example") }
        let screen = try show(SidebarView(), for: model)
        await model.syncAndWait()

        model.report.incomplete = [id]
        try await screen.waitFor(text("Items are missing on the server"))
        model.report.problems = [VaultProblem(vaultId: id, message: "x")]
        try await screen.waitFor(text("Some vaults can’t be synced"))
        let index = try XCTUnwrap(model.snapshot.vaults.firstIndex { $0.id == id })
        model.snapshot.vaults[index].isAvailable = false
        try await screen.waitFor(text("Not on the server"))
        model.snapshot.organizations[0].loginRequired = true
        try await screen.waitFor(text("Log in to “\("Example")” to sync its vaults"))
        model.report.invitations = [Invitation(vaultId: "1", ownerFingerprint: "2")]
        try await screen.tap(text("Shared Vault"))
        XCTAssertEqual(model.sheet?.id, "addContact")
        model.sheet = nil

        // Someone has changed the password on another device.
        let session = try XCTUnwrap(model.session)
        let account = Account(server: session.server(), email: session.email(), password: Self.password)
        let key = session.secretKey()
        let other = try patiently { try Session.signIn(directory: path("other"), account: account, secretKey: key) }
        try patiently {
            try other.changePassword(old: Self.password, new: Self.newPassword, kind: .master, kit: newEmergencyKit())
        }
        try await screen.tap(text("Sign in to sync"))
        XCTAssertEqual(model.sheet?.id, "reconnect")
    }

    func testTheSidebarWithoutTheServer() async throws {
        let model = try openModel()
        let server = try XCTUnwrap(model.session?.server())
        model.lock()
        let file = URL(filePath: model.directory).appending(path: "account.json")
        let account = try String(contentsOf: file, encoding: .utf8)
        try account.replacing(server, with: "http://127.0.0.1:1").write(to: file, atomically: true, encoding: .utf8)
        try await model.unlock(password: Self.password)
        let screen = try show(SidebarView(), for: model)
        model.isOnline = { true }
        await model.syncAndWait()
        try await screen.waitFor(text("Server not reachable"))
        model.isOnline = { false }
        await model.syncAndWait()
        try await screen.waitFor(text("Offline"))
    }

    func testAProxyWithoutTheHeader() async throws {
        let model = try openModel()
        let server = try XCTUnwrap(model.session?.server())
        model.lock()
        let proxy = try await RefusingProxy()
        let file = URL(filePath: model.directory).appending(path: "account.json")
        let account = try String(contentsOf: file, encoding: .utf8)
        try account.replacing(server, with: proxy.address).write(to: file, atomically: true, encoding: .utf8)
        try await model.unlock(password: Self.password)
        await model.syncAndWait()
        XCTAssertEqual(model.syncState, .blocked)
        let screen = try show(SidebarView(), for: model)
        try await screen.tap(text("A proxy refuses access to the server"))
        guard case .settings(.account) = model.sheet else { return XCTFail("\(String(describing: model.sheet))") }
    }

    func testPasswordsWithoutAnItem() async throws {
        let model = try openModel()
        model.sheet = .generator
        let screen = try show(RootView(), for: model)
        UIPasteboard.general.string = ""
        try await screen.tap(text("Copy Password"))
        XCTAssertGreaterThan(UIPasteboard.general.string?.count ?? 0, 11)
        try await wait("the sheet to close") { model.sheet == nil }
        XCTAssertTrue(model.snapshot.items.isEmpty)
    }
}

/// Refuses everything, like a proxy that misses a header.
private final class RefusingProxy: @unchecked Sendable {
    private let listener: NWListener
    let address: String

    init() async throws {
        let listener = try NWListener(using: .tcp, on: .any)
        listener.newConnectionHandler = { connection in
            connection.start(queue: .global())
            connection.receive(minimumIncompleteLength: 1, maximumLength: 1 << 16) { _, _, _, _ in
                let answer = "HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\nConnection: close\r\n\r\nForbidden"
                connection.send(content: Data(answer.utf8), isComplete: true, completion: .idempotent)
            }
        }
        await withCheckedContinuation { done in
            listener.stateUpdateHandler = { if case .ready = $0 { done.resume() } }
            listener.start(queue: .global())
        }
        self.listener = listener
        address = "http://127.0.0.1:\(listener.port?.rawValue ?? 0)"
    }

    deinit { listener.cancel() }
}

extension Character {
    fileprivate var isLetterOrDigit: Bool { isLetter || isNumber }
}
