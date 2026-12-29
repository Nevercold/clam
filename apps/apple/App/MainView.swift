import SwiftUI
import UniformTypeIdentifiers

struct MainView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.undoManager) private var undoManager
    @State private var encryptedFile: Data?
    @State private var filePassword = ""
    @State private var importedCount: Int?
    @State private var column = NavigationSplitViewColumn.content

    var body: some View {
        @Bindable var model = model
        NavigationSplitView(preferredCompactColumn: $column) {
            SidebarView()
                .navigationSplitViewColumnWidth(min: 180, ideal: 210, max: 300)
        } content: {
            ItemList()
                .navigationSplitViewColumnWidth(min: 220, ideal: 280, max: 420)
        } detail: {
            if let item = model.selectedItem {
                ItemDetail(item: item).id(item.id)
            } else if model.selectedItems.count > 1 {
                ContentUnavailableView("\(model.selectedItems.count) Selected", systemImage: "checkmark.circle")
            } else {
                ContentUnavailableView("No Item Selected", systemImage: "key")
            }
        }
        .searchable(text: $model.search, prompt: "Search")
        .onAppear { model.undoManager = undoManager }
        .sheet(item: $model.sheet) { sheet in
            switch sheet {
            case .editor(let draft): ItemEditor(draft: draft)
            case .newVault: VaultNameView(vault: nil)
            case .renameVault(let vault): VaultNameView(vault: vault)
            case .members(let vault): MembersView(vaultId: vault.id)
            case .addContact: AddContactView()
            case .compare(let contact): AddContactView(changed: contact)
            case .export: ExportView()
            case .reconnect: ReconnectView()
            case .codeSetup(let setup): CodeSetupView(setup: setup)
            case .generator: PasswordGeneratorView()
            case .passwordCheck: PasswordCheckView()
            case .joinOrganization(let link): JoinOrganizationView(link: link)
            case .settings(let tab):
                #if os(iOS)
                    SettingsView(path: tab.map { [$0] } ?? [])
                #else
                    EmptyView()
                #endif
            }
        }
        .onChange(of: model.sheet?.id) { model.showLinkedSheet() }
        .fileImporter(isPresented: $model.isImporting, allowedContentTypes: [.json, .commaSeparatedText, .data]) {
            read($0)
        }
        .alert("Enter the password of this file.", isPresented: hasEncryptedFile) {
            SecureField("Password", text: $filePassword)
                .withoutAutoFill()
            Button("Cancel", role: .cancel) { encryptedFile = nil }
            Button("Import") {
                if let file = encryptedFile { importItems(file, password: filePassword) }
                encryptedFile = nil
                filePassword = ""
            }
        }
        .alert("Imported \(importedCount ?? 0) items", isPresented: hasImported) {
            Button("OK") {}
        } message: {
            Text("The file still contains your passwords. Delete it when you no longer need it.")
        }
        .alert("Imported \(model.transferResult?.items ?? 0) items", isPresented: hasTransferResult) {
            Button("OK") {}
        } message: {
            if let count = model.transferResult?.unusablePasskeys, count > 0 {
                Text(
                    "Clam can’t use some of the passkeys: \(count). Keep them in the other app. Attachments are not transferred either."
                )
            } else {
                Text("Compare the items before you delete them in the other app. Attachments are not transferred.")
            }
        }
        .alert(model.errorMessage ?? "", isPresented: hasError) {
            Button("OK") {}
        }
    }

    private var hasEncryptedFile: Binding<Bool> {
        Binding { encryptedFile != nil } set: { if !$0 { encryptedFile = nil } }
    }

    private var hasImported: Binding<Bool> {
        Binding { importedCount != nil } set: { if !$0 { importedCount = nil } }
    }

    private var hasTransferResult: Binding<Bool> {
        Binding { model.transferResult != nil } set: { if !$0 { model.transferResult = nil } }
    }

    private var hasError: Binding<Bool> {
        Binding { model.errorMessage != nil } set: { if !$0 { model.errorMessage = nil } }
    }

    private func read(_ result: Result<URL, any Error>) {
        do {
            let url = try result.get()
            let isScoped = url.startAccessingSecurityScopedResource()
            defer { if isScoped { url.stopAccessingSecurityScopedResource() } }
            importItems(try Data(contentsOf: url), password: nil)
        } catch {
            model.errorMessage = error.userMessage
        }
    }

    private func importItems(_ file: Data, password: String?) {
        let vault = model.vaultForNewItems
        Task {
            do {
                let count = try await model.perform {
                    try $0.importItems(vaultId: vault, contents: file, password: password)
                }
                importedCount = Int(count)
                model.sync()
            } catch VaultError.EncryptedFile where file.starts(with: Data("age-".utf8)) {
                encryptedFile = file
            } catch {
                model.errorMessage = error.userMessage
            }
        }
    }
}

/// What the menu bar has on the Mac.
private struct MoreMenu: View {
    let model: AppModel

    var body: some View {
        Menu("More", systemImage: "ellipsis") {
            Button("New Vault…", systemImage: "plus.rectangle") { model.sheet = .newVault }
            Button("New Contact…", systemImage: "person.badge.plus") { model.sheet = .addContact }
            Divider()
            Button("Generate Password…", systemImage: "dice") { model.sheet = .generator }
            Button("Check Passwords…", systemImage: "checkmark.shield") { model.sheet = .passwordCheck }
            Divider()
            Button("Import…", systemImage: "square.and.arrow.down") { model.isImporting = true }
                .disabled(!model.canCreate)
            Button("Export…", systemImage: "square.and.arrow.up") { model.sheet = .export }
            Divider()
            Button("Lock", systemImage: "lock") { model.lock(byUser: true) }
        }
    }
}

/// Everything the user should notice right away.
private struct Notices: View {
    var body: some View {
        VStack(spacing: 0) {
            EmergencyNotice()
            ServerNotice()
            JoinNotice()
            LoginNotice()
            ChangedContactNotice()
            SyncStatus()
        }
    }
}

struct SidebarView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        List(selection: $model.place) {
            Label("All Items", systemImage: "tray.full").tag(Place.all)
            ForEach(ItemKind.allCases) { kind in
                if model.snapshot.items.contains(where: { $0.isIn(.kind(kind)) }) {
                    Label { Text(kind.pluralTitle) } icon: { Image(systemName: kind.symbol) }
                        .tag(Place.kind(kind))
                }
            }
            Label("Recently Deleted", systemImage: "trash").tag(Place.deleted)

            Section("Vaults") { rows(for: model.vaults(of: nil)) }
            ForEach(model.snapshot.organizations) { organization in
                let vaults = model.vaults(of: organization)
                if !vaults.isEmpty {
                    Section(organization.name) { rows(for: vaults) }
                }
            }
            FolderSection()
            if !model.report.invitations.isEmpty {
                Section("Invitations") {
                    ForEach(model.report.invitations, id: \.vaultId) { _ in
                        Button("Shared Vault", systemImage: "person.badge.plus") { model.sheet = .addContact }
                            .buttonStyle(.plain)
                            .help("Add the owner as a contact to open this vault")
                    }
                }
            }
        }
        .safeAreaInset(edge: .top) { Notices() }
        #if os(iOS)
            .navigationTitle(Text(verbatim: "Clam"))
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("Settings", systemImage: "gear") { model.sheet = .settings(nil) }
                }
                ToolbarItem(placement: .primaryAction) { MoreMenu(model: model) }
            }
        #endif
        .alert(
            "Delete “\(model.vaultToDelete?.name ?? "")” and all its items?",
            isPresented: Binding { model.vaultToDelete != nil } set: { if !$0 { model.vaultToDelete = nil } }
        ) {
            Button("Cancel", role: .cancel) {}
            Button("Delete") {
                if let vault = model.vaultToDelete { model.delete(vault) }
            }
        } message: {
            Text("The vault is deleted for all its members. This can’t be undone.")
        }
        .alert(
            "Remove “\(model.vaultToForget?.name ?? "")” from this Mac?",
            isPresented: Binding { model.vaultToForget != nil } set: { if !$0 { model.vaultToForget = nil } }
        ) {
            Button("Cancel", role: .cancel) {}
            Button("Remove") {
                if let vault = model.vaultToForget { model.forget(vault) }
            }
        } message: {
            Text("The vault is not on the server anymore. This may be the only copy of its items.")
        }
    }

    private func rows(for vaults: [Vault]) -> some View {
        ForEach(vaults, id: \.id) { vault in
            VaultRow(vault: vault)
                .tag(Place.vault(vault.id))
                .contextMenu { VaultActions(vault: vault, model: model) }
        }
    }
}

/// Used by the context menu and the menu bar.
struct VaultActions: View {
    let vault: Vault
    let model: AppModel

    var body: some View {
        Button("Rename…", systemImage: "pencil") { model.sheet = .renameVault(vault) }
            .disabled(vault.role == .read)
        if !vault.isHome {
            Button("Members…", systemImage: "person.2") { model.sheet = .members(vault) }
            Divider()
            if vault.isAvailable {
                Button("Delete…", systemImage: "trash") { model.vaultToDelete = vault }
                    .disabled(!vault.canDelete)
            } else {
                Button("Remove from This Mac…", systemImage: "trash") { model.vaultToForget = vault }
            }
        }
    }
}

private struct VaultRow: View {
    let vault: Vault

    var body: some View {
        Label {
            VStack(alignment: .leading) {
                Text(vault.title)
                if !vault.isAvailable {
                    Text("Not on the server")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        } icon: {
            Image(systemName: vault.members.count > 1 ? "person.2" : "lock.rectangle")
        }
    }
}

/// Leads to a page of the settings.
private struct SettingsNotice: View {
    let text: LocalizedStringKey
    let symbol: String
    let target: SettingsTab
    @Environment(AppModel.self) private var model
    #if os(macOS)
        @Environment(\.openSettings) private var openSettings
        @AppStorage("settingsTab") private var tab = SettingsTab.security
    #endif

    var body: some View {
        Button {
            #if os(macOS)
                tab = target
                openSettings()
            #else
                model.sheet = .settings(target)
            #endif
        } label: {
            Label(text, systemImage: symbol)
                .font(.callout)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 18)
                .padding(.vertical, 6)
                .contentShape(.rect)
        }
        .buttonStyle(.plain)
    }
}

/// Tells the user in time to refuse.
private struct EmergencyNotice: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if let contact = model.snapshot.emergencyContacts.first(where: { $0.availableAt != nil }) {
            SettingsNotice(
                text: "\(contact.email) asks for emergency access", symbol: "staroflife", target: .emergency
            )
            .foregroundStyle(.red)
        }
    }
}

private struct ServerNotice: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.serverVersion?.update == .urgent {
            SettingsNotice(
                text: "Your server needs a security update", symbol: "exclamationmark.shield", target: .account
            )
            .foregroundStyle(.red)
        }
    }
}

/// Someone has used an invitation and waits.
private struct JoinNotice: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if let organization = model.snapshot.organizations.first(where: { !$0.requests.isEmpty }),
            let request = organization.requests.first
        {
            SettingsNotice(
                text: "\(request.name) wants to join “\(organization.name)”",
                symbol: "person.badge.plus",
                target: .organizations
            )
            .foregroundStyle(.secondary)
        }
    }
}

private struct LoginNotice: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if let organization = model.snapshot.organizations.first(where: \.loginRequired) {
            SettingsNotice(
                text: "Log in to “\(organization.name)” to sync its vaults",
                symbol: "person.crop.circle.badge.exclamationmark",
                target: .organizations
            )
            .foregroundStyle(.secondary)
        }
    }
}

/// Contacts with a new identity get nothing until the user has compared it.
private struct ChangedContactNotice: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if let contact = model.report.changedContacts.first {
            Button { model.sheet = .compare(contact) } label: {
                Label("\(contact.email) has a new fingerprint", systemImage: "person.badge.shield.exclamationmark")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 18)
                    .padding(.vertical, 6)
                    .contentShape(.rect)
            }
            .buttonStyle(.plain)
            .help("Compare fingerprints again to keep sharing with this person")
        }
    }
}

/// Only visible when there is something to know or do.
private struct SyncStatus: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        switch model.syncState {
        case .syncing:
            EmptyView()
        case .idle where model.report.problems.isEmpty:
            if !model.report.incomplete.isEmpty {
                let vaults = model.report.incomplete.compactMap { model.vault($0)?.name }
                row("Items are missing on the server", symbol: "exclamationmark.icloud")
                    .help("Vaults: \(vaults.formatted())")
            }
        case .idle:
            row("Some vaults can’t be synced", symbol: "exclamationmark.icloud")
                .help(model.report.problems.map(\.message).joined(separator: "\n"))
        case .offline:
            row("Offline", symbol: "icloud.slash")
                .help("Changes are kept on this Mac and synced later")
        case .unreachable:
            row("Server not reachable", symbol: "exclamationmark.icloud")
                .help("Changes are kept on this Mac and synced later")
        case .blocked:
            SettingsNotice(
                text: "A proxy refuses access to the server", symbol: "exclamationmark.icloud", target: .account
            )
            .foregroundStyle(.secondary)
        case .failed(let message):
            row("Can’t sync", symbol: "exclamationmark.icloud").help(message)
        case .signedOut:
            Button { model.sheet = .reconnect } label: {
                row("Sign in to sync", symbol: "person.crop.circle.badge.exclamationmark")
            }
            .buttonStyle(.plain)
        }
    }

    private func row(_ text: LocalizedStringKey, symbol: String) -> some View {
        Label(text, systemImage: symbol)
            .font(.callout)
            .foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 18)
            .padding(.vertical, 6)
            .contentShape(.rect)
    }
}

struct ItemList: View {
    @Environment(AppModel.self) private var model
    @State private var itemsForNewFolder: [VaultItem] = []
    #if os(iOS)
        @State private var isSelecting = false
        @Environment(\.horizontalSizeClass) private var sizeClass
    #endif

    private var title: String {
        #if os(iOS)
            if isSelecting { return String(localized: "\(model.selectedItems.count) Selected") }
        #endif
        return switch model.place ?? .all {
        case .all: String(localized: "All Items")
        case .kind(let kind): String(localized: kind.pluralTitle)
        case .vault(let id): model.vault(id)?.title ?? ""
        case .folder(let folder): folder
        case .deleted: String(localized: "Recently Deleted")
        }
    }

    var body: some View {
        let items = model.visibleItems
        list(of: items)
        #if os(macOS)
            .onDeleteCommand { model.deleteSelectedItems() }
        #else
            .onChange(of: model.place) { isSelecting = false }
            .navigationBarBackButtonHidden(isSelecting)
            .refreshable { await model.syncAndWait() }
            // The sidebar with the notices is hidden behind the list.
            .safeAreaInset(edge: .top) {
                if sizeClass == .compact { Notices() }
            }
        #endif
        .overlay {
            if items.isEmpty { emptyView }
        }
        .newFolderAlert(
            isPresented: Binding { !itemsForNewFolder.isEmpty } set: { if !$0 { itemsForNewFolder = [] } }
        ) { folder in
            model.set(itemsForNewFolder, in: folder, to: true)
        }
        .navigationTitle(title)
        .toolbar {
            #if os(iOS)
                if isSelecting {
                    selectionToolbar(for: items)
                } else {
                    ToolbarItem {
                        Button("Select") {
                            model.selectedIds = []
                            isSelecting = true
                        }
                        .disabled(items.isEmpty)
                    }
                    ToolbarSpacer(.fixed)
                    ToolbarItem { newItemMenu }
                }
            #else
                ToolbarItem { newItemMenu }
            #endif
        }
    }

    private var newItemMenu: some View {
        Menu("New Item", systemImage: "plus") {
            ForEach(ItemKind.creatable) { kind in
                Button(kind.title, systemImage: kind.symbol) { model.newItem(kind) }
            }
            Divider()
            Button("Generate Password…", systemImage: "dice") { model.sheet = .generator }
        } primaryAction: {
            model.newItem(.login)
        }
        .disabled(!model.canCreate)
        .help("New login. Hold for other kinds of items")
    }

    @ViewBuilder
    private func list(of items: [VaultItem]) -> some View {
        @Bindable var model = model
        #if os(iOS)
            // With several items, a tap would not open one.
            if isSelecting {
                List(items, id: \.id, selection: $model.selectedIds, rowContent: row)
                    .environment(\.editMode, .constant(.active))
            } else {
                List(items, id: \.id, selection: $model.selection, rowContent: row)
            }
        #else
            List(items, id: \.id, selection: $model.selectedIds, rowContent: row)
        #endif
    }

    private func row(_ item: VaultItem) -> some View {
        ItemRow(item: item)
            .draggable(ItemReference(item))
            .contextMenu { menu(for: item) }
            .swipeActions {
                if item.deletedAt != nil {
                    Button("Restore", systemImage: "arrow.uturn.backward") { model.restore([item]) }
                } else if model.canEdit(item) {
                    Button("Delete", systemImage: "trash", role: .destructive) { model.delete([item]) }
                }
            }
    }

    #if os(iOS)
        @ToolbarContentBuilder
        private func selectionToolbar(for items: [VaultItem]) -> some ToolbarContent {
            let selected = model.selectedItems
            ToolbarItem(placement: .topBarLeading) {
                if selected.count < items.count {
                    Button("Select All") { model.selectedIds = Set(items.map(\.id)) }
                } else {
                    Button("Deselect All") { model.selectedIds = [] }
                }
            }
            ToolbarItem(placement: .topBarTrailing) {
                Button("Done", action: endSelecting).bold()
            }
            if model.place == .deleted {
                ToolbarItem(placement: .bottomBar) {
                    Button("Restore", systemImage: "arrow.uturn.backward") {
                        model.restoreSelectedItems()
                        endSelecting()
                    }
                    .disabled(!model.canRestoreSelection)
                }
            } else {
                ToolbarItem(placement: .bottomBar) {
                    Menu("Folders", systemImage: "folder") { folderChoices(for: selected) }
                        .disabled(!model.canEditSelection)
                }
                ToolbarSpacer(.flexible, placement: .bottomBar)
                ToolbarItem(placement: .bottomBar) {
                    Button("Delete", systemImage: "trash") {
                        model.deleteSelectedItems()
                        endSelecting()
                    }
                    .disabled(!model.canEditSelection)
                }
            }
        }

        private func endSelecting() {
            isSelecting = false
            model.selectedIds = []
        }
    #endif

    /// Folders are only marked if all of the items are in them.
    private func folderChoices(for items: [VaultItem]) -> some View {
        let folders = items.first?.folders.filter { folder in items.allSatisfy { $0.folders.contains(folder) } }
        return FolderChoices(selection: folders ?? []) { model.set(items, in: $0, to: $1) } create: {
            itemsForNewFolder = items
        }
    }

    @ViewBuilder
    private var emptyView: some View {
        if !model.search.isEmpty {
            ContentUnavailableView.search(text: model.search)
        } else if model.place == .deleted {
            ContentUnavailableView(
                "No Deleted Items",
                systemImage: "trash",
                description: Text("Deleted items stay here for 30 days.")
            )
        } else {
            ContentUnavailableView {
                Label("No Items", systemImage: "key")
            } description: {
                Text("Add a login, or import your passwords from another app.")
            } actions: {
                Button("New Login") { model.newItem(.login) }
                Button("Import…") { model.isImporting = true }
            }
            .disabled(!model.canCreate)
        }
    }

    @ViewBuilder
    private func menu(for item: VaultItem) -> some View {
        let selected = model.selectedItems
        if selected.count > 1, selected.contains(where: { $0.id == item.id }) {
            if item.deletedAt != nil {
                Button("Restore", systemImage: "arrow.uturn.backward") { model.restoreSelectedItems() }
            } else {
                Menu("Folders", systemImage: "folder") { folderChoices(for: selected) }
                    .disabled(!model.canEditSelection)
                Button("Delete", systemImage: "trash") { model.deleteSelectedItems() }
                    .disabled(!model.canEditSelection)
            }
        } else if item.deletedAt != nil {
            Button("Restore", systemImage: "arrow.uturn.backward") { model.restore([item]) }
        } else {
            if let username = item.text("username") {
                Button("Copy Username", systemImage: "person") { Clipboard.copy(username) }
            }
            if let password = item.text("password") {
                Button("Copy Password", systemImage: "key") { Clipboard.copy(password) }
            }
            Divider()
            Button("Edit", systemImage: "pencil") { model.sheet = .editor(ItemDraft(item)) }
                .disabled(!model.canEdit(item))
            Menu("Folders", systemImage: "folder") { folderChoices(for: [item]) }
                .disabled(!model.canEdit(item))
            Button("Delete", systemImage: "trash") { model.delete([item]) }
                .disabled(!model.canEdit(item))
        }
    }
}

private struct ItemRow: View {
    let item: VaultItem

    var body: some View {
        Label {
            VStack(alignment: .leading, spacing: 2) {
                Text(item.title)
                Text(item.subtitle)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            .lineLimit(1)
        } icon: {
            ItemIcon(item: item)
        }
        .padding(.vertical, 3)
        .accessibilityElement(children: .combine)
    }
}
