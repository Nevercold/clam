import XCTest

@testable import VaultApp

final class AppModelTests: ServerTests {
    private func addLogin(_ title: String, to model: AppModel) async throws -> VaultItem {
        model.newItem(.login)
        guard case .editor(var draft) = model.sheet else { throw XCTSkip("no editor") }
        draft.title = title
        draft.texts = ["username": "ada", "password": "hunter2", "totp": "GEZDGNBVGY3TQOJQ"]
        draft.folders = ["Work/Network", "Home"]
        draft.urls[0].url = " example.org "
        try await model.save(draft)
        model.sheet = nil
        return try XCTUnwrap(model.selectedItem)
    }

    func testItemsAreFoundEditedAndRestored() async throws {
        let model = try openModel()
        let router = try await addLogin("Router", to: model)
        XCTAssertEqual(router.urls, ["example.org"])
        XCTAssertEqual(model.folders.flatMap(\.paths), ["Home", "Work", "Work/Network"])
        let bank = try await addLogin("bank", to: model)
        XCTAssertEqual(model.visibleItems.map(\.title), ["bank", "Router"])

        for place in [Place.kind(.login), .folder("Work"), .vault(router.vaultId)] {
            model.place = place
            XCTAssertEqual(model.visibleItems.count, 2)
        }
        for place in [Place.kind(.card), .folder("Wor"), .vault("x"), .deleted] {
            model.place = place
            XCTAssertEqual(model.visibleItems.count, 0)
        }
        model.place = .all
        model.search = "rout"
        XCTAssertEqual(model.visibleItems.map(\.id), [router.id])
        XCTAssertNil(model.selectedItem, "the selected item is not in the list")
        XCTAssertFalse(model.canEditSelection)
        model.editSelectedItem()
        XCTAssertNil(model.sheet)

        // Saving something that the search would hide ends the search.
        var draft = ItemDraft(bank)
        draft.texts["username"] = "ben"
        try await model.save(draft)
        XCTAssertEqual(model.search, "")
        XCTAssertEqual(model.selectedItem?.text("username"), "ben")
        XCTAssertEqual(model.selectedItem?.text("password"), "hunter2")
        model.editSelectedItem()
        XCTAssertEqual(model.sheet?.id, "editor")
        model.sheet = nil

        let undoManager = UndoManager()
        model.undoManager = undoManager
        model.deleteSelectedItems()
        try await wait("the item to go") { model.visibleItems.count == 1 }
        XCTAssertNil(model.selectedItem)
        undoManager.undo()
        try await wait("the item to come back") { model.visibleItems.count == 2 }
        model.delete([bank])
        try await wait("the item to go") { model.visibleItems.count == 1 }
        model.place = .deleted
        model.selection = bank.id
        XCTAssertFalse(model.canEditSelection)
        model.restoreSelectedItems()
        try await wait("the item to come back") { model.visibleItems.isEmpty }
    }

    func testManyItemsAtOnce() async throws {
        let model = try openModel()
        let router = try await addLogin("Router", to: model)
        let count = 500
        let file = "name,url,username,password\n" + (0..<count).map { "Login \($0),https://a\($0).example,ada,x\n" }.joined()
        let vault = router.vaultId
        _ = try await model.perform { try $0.importItems(vaultId: vault, contents: Data(file.utf8), password: nil) }
        XCTAssertEqual(model.visibleItems.count, count + 1)

        model.search = "Login"
        model.selectedIds = Set(model.snapshot.items.map(\.id))
        XCTAssertEqual(model.selectedItems.count, count, "only what is in the list")
        XCTAssertNil(model.selectedItem)
        XCTAssertNil(model.selection)
        model.set(model.selectedItems, in: "Old", to: true)
        try await wait("the folder") { model.selectedItems.allSatisfy { $0.folders == ["Old"] } }
        let undoManager = UndoManager()
        model.undoManager = undoManager
        let start = ContinuousClock.now
        model.deleteSelectedItems()
        try await wait("the items to go") { model.visibleItems.isEmpty }
        print("deleted \(count) items in \(start.duration(to: .now))")
        model.search = ""
        XCTAssertEqual(model.visibleItems.map(\.id), [router.id])
        undoManager.undo()
        try await wait("the items to come back") { model.visibleItems.count == count + 1 }
        XCTAssertFalse(model.canRestoreSelection)
    }

    func testFolders() async throws {
        let model = try openModel()
        let router = try await addLogin("Router", to: model)
        let other = Field(name: "tag. Work / Old", value: .tag(name: " Work / Old"))
        let empty = Field(name: "custom.1", value: .custom(label: "Empty", text: "", hidden: false))
        try await model.perform {
            _ = try $0.saveItem(vaultId: router.vaultId, id: router.id, fields: [other, empty], removed: [])
        }
        var item: VaultItem? { model.snapshot.items.first { $0.id == router.id } }
        func wait(for folders: [String]) async throws {
            try await self.wait("\(folders)") { item?.folders == folders }
        }
        try await wait(for: ["Home", "Work/Network", "Work/Old"])
        XCTAssertEqual(model.folders.map(\.name), ["Home", "Work"])
        XCTAssertEqual(model.folders[1].children.map(\.name), ["Network", "Old"])

        model.set([router], in: "Home", to: false)
        try await wait(for: ["Work/Network", "Work/Old"])
        XCTAssertTrue(item?.tags.contains(" Work / Old") == true, "it is not written again")
        model.place = .folder("Work/Network")
        model.openFolders = ["Work"]
        model.renameFolder("Work", to: " Office / Berlin/")
        try await wait(for: ["Office/Berlin/Network", "Office/Berlin/Old"])
        XCTAssertEqual(model.place, .folder("Office/Berlin/Network"))
        XCTAssertEqual(model.openFolders, ["Office/Berlin"])
        model.renameFolder("Office", to: " / ")

        model.move([ItemReference(router)], to: "Office")
        try await wait(for: ["Office", "Office/Berlin/Old"])
        // Into itself.
        model.renameFolder("Office", to: "Office/Berlin")
        try await wait(for: ["Office/Berlin", "Office/Berlin/Berlin/Old"])
        model.place = .all
        model.move([ItemReference(router)], to: "Private")
        try await wait(for: ["Office/Berlin", "Office/Berlin/Berlin/Old", "Private"])

        model.place = .folder("Office/Berlin")
        model.newItem(.login)
        guard case .editor(let draft) = model.sheet else { return XCTFail("no editor") }
        XCTAssertEqual(draft.folders, ["Office/Berlin"])
        model.sheet = nil
        model.deleteFolder("Office")
        XCTAssertEqual(model.place, .all)
        try await wait(for: ["Private"])
        XCTAssertTrue(item?.fields.contains(empty) == true, "nothing else has changed")
        model.lock()
        XCTAssertTrue(model.openFolders.isEmpty)
    }

    func testCopying() async throws {
        let model = try openModel()
        _ = try await addLogin("Router", to: model)
        model.copy("password")
        XCTAssertEqual(UIPasteboard.general.string, "hunter2")
        model.copy("missing")
        XCTAssertEqual(UIPasteboard.general.string, "hunter2")
        model.copyCode()
        XCTAssertEqual(UIPasteboard.general.string?.count, 6)
        model.selection = nil
        model.copyCode()
        UIPasteboard.general.items = []
    }

    func testNothingIsLeftAfterLocking() async throws {
        let model = try openModel()
        _ = try await addLogin("Router", to: model)
        await model.syncAndWait()
        XCTAssertEqual(model.syncState, .idle)
        XCTAssertFalse(model.wasLocked)
        model.search = "x"
        model.sheet = .export
        model.lock(byUser: true)
        XCTAssertTrue(model.wasLocked)
        XCTAssertNil(model.session)
        XCTAssertNil(model.sheet)
        XCTAssertEqual(model.search, "")
        XCTAssertTrue(model.snapshot.items.isEmpty && model.snapshot.fingerprint.isEmpty)
        model.lock()
        XCTAssertTrue(model.wasLocked, "locking twice changes nothing")
        do {
            try await model.perform { try $0.deleteQuickKey() }
            XCTFail("the vault is locked")
        } catch {
            XCTAssert(error is CancellationError)
        }

        await assertWrongPassword { try await model.unlock(password: "wrong") }
        XCTAssertFalse(model.isUnlocked)
        try await model.unlock(password: Self.password)
        XCTAssertEqual(model.visibleItems.map(\.title), ["Router"])
        model.lock()
        XCTAssertFalse(model.wasLocked)
        // The next start of the app.
        guard case .locked = AppModel().phase else { return XCTFail("the account is missing") }
    }

    func testVaults() async throws {
        let model = try openModel()
        let home = try XCTUnwrap(model.snapshot.vaults.first)
        XCTAssertFalse(home.title.isEmpty)
        let id = try await model.perform { try $0.createVault(name: "Family") }
        XCTAssertEqual(model.vaults(of: nil).count, 2)
        XCTAssertEqual(model.vaultForNewItems, home.id)
        model.place = .vault(id)
        XCTAssertEqual(model.openVault?.name, "Family")
        XCTAssertEqual(model.vaultForNewItems, id)
        let organization = try await model.perform { session in
            let id = try session.createOrganization(name: "Example")
            _ = try session.createOrganizationVault(id: id, name: "Servers")
            return id
        }
        let example = try XCTUnwrap(model.snapshot.organizations.first { $0.id == organization })
        XCTAssertTrue(example.isAdmin && example.isOwner)
        XCTAssertEqual(model.vaults(of: example).map(\.name), ["Servers"])
        XCTAssertTrue(model.vaults(of: example).allSatisfy(\.canDelete))
        XCTAssertEqual(model.vaults(of: nil).count, 2)
        model.delete(try XCTUnwrap(model.vault(id)))
        XCTAssertEqual(model.place, .all)
        try await wait("the vault to go") { model.vault(id) == nil }

        // The home vault stays.
        model.place = .vault(home.id)
        model.forget(home)
        try await wait("the error") { model.errorMessage != nil }
        XCTAssertNotNil(model.vault(home.id))
    }

    func testVaultsOfOthersCanBeReadOnly() async throws {
        let model = try openModel()
        let ben = try register("ben", in: path("ben"))
        let vault = try ben.createVault(name: "Family")
        let fields = [
            Field(name: "type", value: .text(text: "login")), Field(name: "title", value: .text(text: "Router")),
        ]
        _ = try ben.saveItem(vaultId: vault, id: nil, fields: fields, removed: [])
        let ada = try XCTUnwrap(model.session?.email())
        try ben.addContact(contact: ben.findPerson(email: ada))
        try ben.shareVault(id: vault, email: ada, role: .read)
        await model.syncAndWait()
        XCTAssertEqual(model.report.invitations.map(\.vaultId), [vault])
        let email = ben.email()
        try await model.perform { try $0.addContact(contact: $0.findPerson(email: email)) }
        await model.syncAndWait()

        let item = try XCTUnwrap(model.visibleItems.first)
        XCTAssertFalse(model.canEdit(item))
        XCTAssertEqual(model.vault(vault)?.canManage, false)
        XCTAssertEqual(model.writableVaults.count, 1)
        model.place = .vault(vault)
        XCTAssertNotEqual(model.vaultForNewItems, vault)
        model.selection = item.id
        model.deleteSelectedItems()
        XCTAssertEqual(model.visibleItems.count, 1)

        try ben.deleteVault(id: vault)
        await model.syncAndWait()
        let old = try XCTUnwrap(model.vault(vault))
        XCTAssertFalse(old.isAvailable)
        model.forget(old)
        XCTAssertEqual(model.place, .all)
        try await wait("the copy to go") { model.vault(vault) == nil }
    }

    func testLinksWaitUntilTheVaultIsOpen() throws {
        let model = AppModel()
        guard case .welcome = model.phase else { return XCTFail("there is an account") }
        model.open(try XCTUnwrap(URL(string: "https://example.org")))
        XCTAssertNotNil(model.errorMessage)
        XCTAssertNil(model.linkedSheet)
        model.open(try XCTUnwrap(URL(string: "vault-invite:abc")))
        XCTAssertNil(model.sheet)
        model.open(try register("ada"))
        guard case .joinOrganization("vault-invite:abc") = model.sheet else { return XCTFail("no invitation") }
        model.open(try XCTUnwrap(URL(string: "otpauth://totp/Shop:ada?secret=GEZDGNBVGY3TQOJQ")))
        XCTAssertEqual(model.sheet?.id, "joinOrganization", "one sheet after the other")
        model.sheet = nil
        model.showLinkedSheet()
        XCTAssertEqual(model.sheet?.id, "codeSetup")
    }

    func testSyncTellsWhatIsWrong() async throws {
        let model = try openModel()
        await model.syncAndWait()
        let session = try XCTUnwrap(model.session)
        let account = Account(server: session.server(), email: session.email(), password: Self.password)
        let key = session.secretKey()
        let other = try patiently { try Session.signIn(directory: path("other"), account: account, secretKey: key) }
        var kit = try newEmergencyKit()
        kit.secretKey = key
        try patiently { try other.changePassword(old: Self.password, new: Self.newPassword, kind: .master, kit: kit) }
        // The model also syncs on its own when something has changed.
        try await wait("the password to be asked for") { model.syncState == .signedOut }

        // The new password also unlocks this device after it was used once.
        try await model.perform { try $0.reconnect(password: ServerTests.newPassword, secretKey: nil) }
        model.sync()
        try await wait("the sync to work again") { model.syncState == .idle }
        let device = try XCTUnwrap(model.snapshot.devices.first(where: \.isCurrent))
        try patiently { try other.removeDevice(id: device.id, password: Self.newPassword, kit: newEmergencyKit()) }
        model.sync()
        try await wait("the session to end") { ![.idle, .syncing].contains(model.syncState) }
    }

    func testWorkingWithoutTheServer() async throws {
        let model = try openModel()
        let server = try XCTUnwrap(model.session?.server())
        model.lock()
        let file = URL(filePath: model.directory).appending(path: "account.json")
        let account = try String(contentsOf: file, encoding: .utf8)
        try account.replacing(server, with: "http://127.0.0.1:1").write(to: file, atomically: true, encoding: .utf8)
        try await model.unlock(password: Self.password)
        try await wait("the network") { model.isOnline() }
        for (isOnline, state) in [(true, AppModel.SyncState.unreachable), (false, .offline)] {
            model.isOnline = { isOnline }
            await model.syncAndWait()
            XCTAssertEqual(model.syncState, state)
        }
        _ = try await addLogin("Router", to: model)
        XCTAssertEqual(model.visibleItems.count, 1)
    }

    func testAccountsCanBeRemoved() async throws {
        let model = try openModel()
        try await model.removeLockedAccount()
        XCTAssertTrue(model.isUnlocked, "only for a locked account")
        try await model.removeFromDevice()
        guard case .welcome = model.phase else { return XCTFail("still there") }
        XCTAssertFalse(try accountExists(directory: model.directory))
        try await model.removeFromDevice()

        model.open(try register("ada"))
        model.lock()
        try await model.removeLockedAccount()
        XCTAssertFalse(try accountExists(directory: model.directory))

        model.open(try register("ada"))
        await assertWrongPassword { try await model.deleteAccount(password: "wrong") }
        XCTAssertTrue(model.isUnlocked)
        try await model.deleteAccount(password: Self.password)
        guard case .welcome = model.phase else { return XCTFail("still there") }
        try await model.deleteAccount(password: Self.password)
    }

    func testAttachments() async throws {
        let model = try openModel()
        let item = try await addLogin("Router", to: model)
        let file = URL(filePath: path("notes.txt"))
        try Data("contents".utf8).write(to: file)
        try await model.attach([file], to: item)
        let attachment = try XCTUnwrap(model.selectedItem?.attachments.first)
        XCTAssertEqual(attachment.fileName, "notes.txt")
        XCTAssertEqual(attachment.size, 8)
        let copy = URL(filePath: path("copy.txt"))
        try await model.save(attachment, of: item, to: copy)
        XCTAssertEqual(try Data(contentsOf: copy), Data("contents".utf8))
        do {
            try await model.attach([.temporaryDirectory], to: item)
            XCTFail("a directory is not a file")
        } catch VaultError.UnreadableFile {}

        // Editing the item keeps the file.
        var draft = ItemDraft(try XCTUnwrap(model.selectedItem))
        draft.title = "Gateway"
        try await model.save(draft)
        XCTAssertEqual(model.selectedItem?.attachments, [attachment])
        try await model.remove(attachment, from: item)
        XCTAssertEqual(model.selectedItem?.attachments, [])
    }

    /// The system does not always tell when the app is active again.
    func testTheCoverGoesOnItsOwn() async throws {
        let model = try openModel()
        XCTAssertTrue(model.isUnlocked)
        func covers() -> [UIWindow] {
            UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.flatMap(\.windows)
                .filter { $0.windowLevel == .alert + 1 && !$0.isHidden }
        }
        NotificationCenter.default.post(name: UIApplication.willResignActiveNotification, object: nil)
        XCTAssertFalse(covers().isEmpty)
        try await wait("the cover to go") { covers().isEmpty }
    }

    func testTheServerTellsItsVersion() async throws {
        let model = try openModel()
        await model.syncAndWait()
        try await wait("the version") { model.serverVersion != nil }
        XCTAssertEqual(model.serverVersion?.update, .current)
        XCTAssertEqual(model.serverVersion?.version.split(separator: ".").count, 3)
        model.lock()
        XCTAssertNil(model.serverVersion)
    }

    func testAppLocksInTheBackground() async throws {
        let model = try openModel()
        let center = NotificationCenter.default
        let defaults = UserDefaults.standard
        defer { defaults.removeObject(forKey: AutoLock.minutesKey) }
        defaults.set(5, forKey: AutoLock.minutesKey)
        center.post(name: UIApplication.willResignActiveNotification, object: nil)
        center.post(name: UIApplication.didEnterBackgroundNotification, object: nil)
        center.post(name: UIApplication.willEnterForegroundNotification, object: nil)
        center.post(name: UIApplication.didBecomeActiveNotification, object: nil)
        XCTAssertTrue(model.isUnlocked)
        defaults.set(0, forKey: AutoLock.minutesKey)
        center.post(name: UIApplication.didEnterBackgroundNotification, object: nil)
        XCTAssertFalse(model.isUnlocked)
        XCTAssertFalse(model.wasLocked, "Face ID may ask again")
        try await model.unlock(password: Self.password)
        center.post(name: UIApplication.protectedDataWillBecomeUnavailableNotification, object: nil)
        XCTAssertFalse(model.isUnlocked)
    }
}
