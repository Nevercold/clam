import AuthenticationServices
import SwiftUI

enum Place: Hashable {
    case all
    case kind(ItemKind)
    case vault(String)
    case folder(String)
    case deleted
}

extension Snapshot {
    static let empty = Snapshot(
        fingerprint: "", passwordKind: .master, isManaged: false, emergencyContacts: [], emergencyOffers: [],
        vaults: [], organizations: [], pendingOrganizations: [], items: [], contacts: [], devices: [])
}

extension SyncReport {
    static let empty = SyncReport(invitations: [], changedContacts: [], problems: [], incomplete: [])
}

extension VaultItem {
    func isIn(_ place: Place) -> Bool {
        guard deletedAt == nil else { return place == .deleted }
        return switch place {
        case .all: true
        case .kind(let kind): itemKind == kind
        case .vault(let id): vaultId == id
        case .folder(let folder): folders.contains { FolderPath.contains(folder, $0) }
        case .deleted: false
        }
    }
}

enum Sheet: Identifiable {
    case editor(ItemDraft)
    case newVault
    case renameVault(Vault)
    case members(Vault)
    case addContact
    case compare(Contact)
    case export
    case reconnect
    case codeSetup(CodeSetup)
    case generator
    case passwordCheck
    case joinOrganization(String)
    case settings(SettingsTab?)

    var id: String {
        switch self {
        case .codeSetup: "codeSetup"
        case .generator: "generator"
        case .passwordCheck: "passwordCheck"
        case .joinOrganization: "joinOrganization"
        case .settings: "settings"
        case .editor: "editor"
        case .newVault: "newVault"
        case .renameVault: "renameVault"
        case .members: "members"
        case .addContact: "addContact"
        case .compare: "compare"
        case .export: "export"
        case .reconnect: "reconnect"
        }
    }
}

/// What came from another password manager.
struct TransferResult: Equatable {
    let items: Int
    let unusablePasskeys: Int
}

@MainActor
@Observable
final class AppModel {
    enum Phase {
        case welcome
        case locked
        case unlocked(Session)
    }

    enum SyncState: Equatable {
        case idle
        case syncing
        /// The device has no network.
        case offline
        /// The device is online, but the server does not answer.
        case unreachable
        /// A proxy in front of the server does not let this device through.
        case blocked
        case signedOut
        case failed(String)
    }

    private(set) var phase: Phase
    var snapshot = Snapshot.empty
    private(set) var syncState = SyncState.idle
    var report = SyncReport.empty

    var place: Place? = .all {
        didSet {
            if place != oldValue { selectedIds = [] }
        }
    }
    var selectedIds: Set<String> = []
    var search = ""
    /// Not stored, because the names are secret.
    var openFolders: Set<String> = []
    var sheet: Sheet?
    var isImporting = false
    var transferResult: TransferResult?
    var serverVersion: ServerVersion?
    var vaultToDelete: Vault?
    var vaultToForget: Vault?
    var folderToRename: String?
    var folderToDelete: String?
    var errorMessage: String?
    /// The account is gone, but not its keys at the organization.
    var hasKeysLeft = false

    /// Waits until the account is unlocked and no other sheet is open.
    @ObservationIgnored var linkedSheet: Sheet?
    /// Items that another app hands over. They also wait for the account.
    @ObservationIgnored private(set) var transferToken: UUID?
    @ObservationIgnored var undoManager: UndoManager?
    @ObservationIgnored var isOnline: () -> Bool = { Connection.shared.isOnline }
    let siteIcons = SiteIcons()
    let passwordCheck: PasswordCheck
    @ObservationIgnored private var syncTask: Task<Void, Never>?
    @ObservationIgnored private var serverChecked: ContinuousClock.Instant?
    @ObservationIgnored private var watchTask: Task<Void, Never>?
    @ObservationIgnored private var autoLock: AutoLock?

    /// Touch ID is only asked for without a click when the app starts, and not
    /// right after the user has locked it. On iPhone and iPad it is also asked
    /// for when the app has locked itself.
    @ObservationIgnored private(set) var wasLocked = false

    let directory = Storage.directory

    init(passwordCheck: PasswordCheck = PasswordCheck()) {
        self.passwordCheck = passwordCheck
        Storage.prepare()
        let exists = (try? accountExists(directory: directory)) ?? false
        phase = exists ? .locked : .welcome
        // It needs a moment before it knows the network.
        _ = Connection.shared
        autoLock = AutoLock { [weak self] in self?.lock() }
        PasskeyNotification.observe { [weak self] in self?.sync() }
        #if os(macOS)
            NotificationCenter.default.addObserver(
                forName: NSApplication.willTerminateNotification, object: nil, queue: .main
            ) { _ in
                MainActor.assumeIsolated { Clipboard.clear() }
            }
        #endif
        #if os(iOS)
            Self.removePreviews()
            NotificationCenter.default.addObserver(
                forName: UIApplication.willEnterForegroundNotification, object: nil, queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated { self?.sync() }
            }
        #endif
    }

    var session: Session? {
        if case .unlocked(let session) = phase { session } else { nil }
    }

    var isUnlocked: Bool { session != nil }

    // MARK: Session

    func open(_ session: Session) {
        snapshot = session.snapshot()
        phase = .unlocked(session)
        place = .all
        syncState = .idle
        updateSuggestions()
        showLinkedSheet()
        receiveTransfer()
        #if os(iOS)
            Notifications.refresh(in: self)
        #endif
    }

    /// Opens an invitation, or a link for setting up one-time codes.
    func open(_ url: URL) {
        if url.scheme?.lowercased() == "vault-invite" {
            linkedSheet = .joinOrganization(url.absoluteString)
        } else if let setup = CodeSetup(url) {
            linkedSheet = .codeSetup(setup)
        } else {
            errorMessage = String(localized: "This link can’t be used here.")
            return
        }
        showLinkedSheet()
    }

    func receiveTransfer(token: UUID) {
        transferToken = token
        receiveTransfer()
    }

    private func receiveTransfer() {
        guard isUnlocked, let token = transferToken else { return }
        transferToken = nil
        Task {
            #if os(iOS)
                // Face ID may still be in front of the app.
                for _ in 0..<100 where UIApplication.shared.applicationState != .active {
                    try? await Task.sleep(for: .milliseconds(100))
                }
            #endif
            do {
                let data = try await ASCredentialImportManager().importCredentials(token: token)
                try await add(CredentialTransfer(data))
            } catch {
                errorMessage = error.userMessage
            }
        }
    }

    /// Always into the private vault, because the one that is open could be shared.
    func add(_ transfer: CredentialTransfer) async throws {
        let vault = snapshot.vaults.first(where: \.isHome)?.id ?? vaultForNewItems
        let contents = try transfer.encoded()
        let count = try await perform {
            try $0.importItems(vaultId: vault, contents: contents, password: nil)
        }
        transferResult = TransferResult(items: Int(count), unusablePasskeys: transfer.unusablePasskeys)
        sync()
    }

    func showLinkedSheet() {
        guard isUnlocked, sheet == nil, let linkedSheet else { return }
        self.linkedSheet = nil
        sheet = linkedSheet
    }

    func unlock(password: String) async throws {
        // A sync that was running when the account was locked still uses the files.
        await syncTask?.value
        let directory = directory
        let session = try await inBackground {
            let session = try Session.unlock(directory: directory, password: password)
            QuickUnlock.passwordWasUsed(in: session)
            return session
        }
        open(session)
        sync(password: password)
    }

    func unlockWithTouchID() async throws {
        #if os(macOS)
            let approval: QuickUnlock.Approval? = nil
        #else
            let approval = try await QuickUnlock.approve()
        #endif
        await syncTask?.value
        let directory = directory
        let session = try await inBackground {
            try QuickUnlock.withKey(approval) { try Session.unlockQuick(directory: directory, key: $0) }
        }
        open(session)
        sync()
    }

    func updateSuggestions() {
        let items = snapshot.items
        Task { await AutoFillIdentity.update(with: items) }
    }

    func lock(byUser: Bool = false) {
        guard isUnlocked else { return }
        #if os(macOS)
            wasLocked = true
            Clipboard.clear()
        #else
            wasLocked = byUser
        #endif
        watchTask?.cancel()
        phase = .locked
        snapshot = .empty
        report = .empty
        selectedIds = []
        search = ""
        openFolders = []
        siteIcons.clear()
        passwordCheck.clear()
        sheet = nil
        linkedSheet = nil
        vaultToDelete = nil
        vaultToForget = nil
        folderToRename = nil
        folderToDelete = nil
        transferResult = nil
        serverVersion = nil
        serverChecked = nil
        errorMessage = nil
        #if os(iOS)
            Self.removePreviews()
        #endif
        undoManager?.removeAllActions()
    }

    func removeFromDevice() async throws {
        guard let session else { return }
        watchTask?.cancel()
        await syncTask?.value
        try await inBackground { try session.removeFromDevice() }
        forgetAccount()
        lock()
        phase = .welcome
    }

    /// Deletes the account from the server as well.
    func deleteAccount(password: String) async throws {
        guard let session else { return }
        watchTask?.cancel()
        await syncTask?.value
        let isComplete: Bool
        do {
            isComplete = try await inBackground { try session.deleteAccount(password: password) }
        } catch {
            sync()
            throw error
        }
        forgetAccount()
        lock()
        phase = .welcome
        hasKeysLeft = !isComplete
    }

    /// For a forgotten password. The recovery key works on the welcome screen.
    func removeLockedAccount() async throws {
        guard case .locked = phase else { return }
        await syncTask?.value
        let directory = directory
        try await inBackground { try removeAccount(directory: directory) }
        forgetAccount()
        phase = .welcome
    }

    private func forgetAccount() {
        QuickUnlock.disable()
        AutoFillIdentity.removeAll()
        siteIcons.removeAll()
        #if os(iOS)
            Notifications.forget()
        #endif
    }

    /// Changes something and shows the result.
    func perform<T: Sendable>(_ work: @escaping @Sendable (Session) throws -> T) async throws -> T {
        guard let session else { throw CancellationError() }
        defer { refresh(session) }
        return try await inBackground { try work(session) }
    }

    private func refresh(_ session: Session) {
        if self.session === session {
            snapshot = session.snapshot()
            updateSuggestions()
        }
    }

    /// Like `perform`, for actions without a form that could show the error.
    func performAndSync(_ work: @escaping @Sendable (Session) throws -> Void) {
        Task {
            do {
                try await perform(work)
                sync()
            } catch {
                errorMessage = error.userMessage
            }
        }
    }

    // MARK: Sync

    /// For lists that are pulled down.
    func syncAndWait() async {
        sync()
        await syncTask?.value
    }

    /// With a password, an expired session is renewed.
    func sync(password: String? = nil) {
        guard let session else { return }
        let running = syncTask
        syncTask = Task {
            await running?.value
            guard self.session === session else { return }
            syncState = .syncing
            let state: SyncState
            do {
                report = try await inBackground {
                    do {
                        return try session.sync()
                    } catch VaultError.SignedOut where password != nil {
                        try session.reconnect(password: password ?? "", secretKey: nil)
                        QuickUnlock.passwordWasUsed(in: session)
                        return try session.sync()
                    }
                }
                state = .idle
            } catch VaultError.Offline {
                state = isOnline() ? .unreachable : .offline
            } catch VaultError.Blocked {
                state = .blocked
            } catch VaultError.SignedOut, VaultError.WrongPassword, VaultError.NotReleased, VaultError.AccountBlocked {
                // The form for the password shows the reason.
                state = .signedOut
            } catch {
                state = .failed(error.userMessage)
            }
            guard self.session === session else {
                report = .empty
                return
            }
            syncState = state
            refresh(session)
            watch(session)
            if state == .idle { await checkServer(session) }
        }
    }

    /// Once an hour is enough. A server that does not answer is no reason to
    /// worry the user. Part of the sync, because unlocking waits for that one.
    private func checkServer(_ session: Session) async {
        if let serverChecked, serverChecked.duration(to: .now) < .seconds(3600) { return }
        serverChecked = .now
        let version = try? await inBackground { try session.serverVersion() }
        if self.session === session, let version { serverVersion = version }
    }

    private func watch(_ session: Session) {
        watchTask?.cancel()
        let state = syncState
        guard state != .signedOut else { return }
        let watcher = state == .idle ? session.watcher() : nil
        watchTask = Task { [weak self] in
            if let watcher {
                while !Task.isCancelled {
                    guard let changed = try? await inBackground({ try watcher.wait() }) else {
                        try? await Task.sleep(for: .seconds(30))
                        break
                    }
                    if changed { break }
                }
            } else {
                try? await Task.sleep(for: .seconds(30))
            }
            if !Task.isCancelled { self?.sync() }
        }
    }

    // MARK: Items

    /// For a single item. Nil if there are several.
    var selection: String? {
        get { selectedIds.count == 1 ? selectedIds.first : nil }
        set { selectedIds = newValue.map { [$0] } ?? [] }
    }

    /// Nothing is selected when the item is not in the list, for example after deleting it.
    var selectedItem: VaultItem? {
        let items = selectedItems
        return items.count == 1 ? items[0] : nil
    }

    var selectedItems: [VaultItem] {
        selectedIds.isEmpty ? [] : visibleItems.filter { selectedIds.contains($0.id) }
    }

    var visibleItems: [VaultItem] {
        let place = place ?? .all
        return snapshot.items
            .filter { $0.isIn(place) && $0.matches(search) }
            .sorted { $0.title.localizedStandardCompare($1.title) == .orderedAscending }
    }

    func vault(_ id: String) -> Vault? {
        snapshot.vaults.first { $0.id == id }
    }

    /// Without an organization, the vaults of the user and those that others
    /// have shared.
    func vaults(of organization: Organization?) -> [Vault] {
        let known = Set(snapshot.organizations.map(\.id))
        return snapshot.vaults.filter { vault in
            let id = vault.organizationId.flatMap { known.contains($0) ? $0 : nil }
            return id == organization?.id
        }
    }

    /// The vault that is selected in the sidebar.
    var openVault: Vault? {
        if case .vault(let id) = place { vault(id) } else { nil }
    }

    var writableVaults: [Vault] {
        snapshot.vaults.filter { $0.role != .read }
    }

    var canCreate: Bool { !writableVaults.isEmpty }

    func canEdit(_ item: VaultItem) -> Bool {
        item.deletedAt == nil && vault(item.vaultId).map { $0.role != .read } == true
    }

    var canEditSelection: Bool { selectedItems.contains(where: canEdit) }
    var canRestoreSelection: Bool { selectedItems.contains { $0.deletedAt != nil } }

    /// New items go into the vault that is open, otherwise into the private one.
    var vaultForNewItems: String {
        if case .vault(let id) = place, writableVaults.contains(where: { $0.id == id }) {
            return id
        }
        return (writableVaults.first(where: \.isHome) ?? writableVaults.first)?.id ?? ""
    }

    func newItem(_ kind: ItemKind) {
        var draft = ItemDraft(kind: kind, vaultId: vaultForNewItems)
        if case .folder(let folder) = place { draft.folders = [folder] }
        sheet = .editor(draft)
    }

    func editSelectedItem() {
        if let item = selectedItem, canEdit(item) {
            sheet = .editor(ItemDraft(item))
        }
    }

    func save(_ draft: ItemDraft) async throws {
        let (fields, removed) = draft.changes
        let id = try await perform {
            try $0.saveItem(vaultId: draft.vaultId, id: draft.id, fields: fields, removed: removed)
        }
        if !visibleItems.contains(where: { $0.id == id }) {
            place = .all
            search = ""
        }
        selection = id
        sync()
    }

    /// Deleting is not confirmed, because it can be undone.
    func delete(_ items: [VaultItem]) {
        let items = items.filter(canEdit)
        guard !items.isEmpty else { return }
        performAndSync { try $0.deleteItems(items: items.map { ItemId(vaultId: $0.vaultId, id: $0.id) }) }
        undoManager?.registerUndo(withTarget: self) { model in
            MainActor.assumeIsolated { model.restore(items) }
        }
        undoManager?.setActionName(
            items.count == 1 ? String(localized: "Delete Item") : String(localized: "Delete Items"))
    }

    func restore(_ items: [VaultItem]) {
        performAndSync { try $0.restoreItems(items: items.map { ItemId(vaultId: $0.vaultId, id: $0.id) }) }
    }

    func deleteSelectedItems() {
        delete(selectedItems)
    }

    func restoreSelectedItems() {
        restore(selectedItems.filter { $0.deletedAt != nil })
    }

    func copy(_ field: String) {
        if let text = selectedItem?.text(field) { Clipboard.copy(text) }
    }

    func copyCode() {
        guard let settings = selectedItem?.text("totp") else { return }
        let now = UInt64(Date.now.timeIntervalSince1970)
        if let code = try? oneTimeCode(settings: settings, unixSeconds: now) {
            Clipboard.copy(code.code)
        }
    }

    // MARK: Vaults

    func delete(_ vault: Vault) {
        if place == .vault(vault.id) { place = .all }
        performAndSync { try $0.deleteVault(id: vault.id) }
    }

    /// Removes the copy of a vault that is not on the server anymore.
    func forget(_ vault: Vault) {
        if place == .vault(vault.id) { place = .all }
        performAndSync { try $0.forgetVault(id: vault.id) }
    }
}
