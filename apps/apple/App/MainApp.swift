import AuthenticationServices
import SwiftUI

@main
struct MainApp: App {
    #if os(iOS)
        @UIApplicationDelegateAdaptor private var delegate: AppDelegate
    #endif
    @State private var model = AppModel()

    var body: some Scene {
        #if os(macOS)
        // The name of the app. The translated "Vault" is the kind that holds items.
        Window(Text(verbatim: "Clam"), id: "main") {
            RootView()
                .environment(model)
                .frame(minWidth: 720, minHeight: 440)
                .onOpenURL { model.open($0) }
        }
        .defaultSize(width: 1040, height: 660)
        .commands { AppCommands(model: model) }

        Window("About Clam", id: AboutWindow.id) { AboutWindow() }
            .windowResizability(.contentSize)
            .defaultLaunchBehavior(.suppressed)
            .restorationBehavior(.disabled)
        Window("Acknowledgements", id: AboutWindow.acknowledgements) { AcknowledgementsView() }
            .defaultLaunchBehavior(.suppressed)
            .restorationBehavior(.disabled)

        Settings {
            SettingsView()
                .environment(model)
        }
        #else
        WindowGroup {
            RootView()
                .environment(model)
                .onOpenURL { model.open($0) }
        }
        .commands { AppCommands(model: model) }
        #endif
    }
}

struct RootView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        @Bindable var model = model
        Group {
            switch model.phase {
            case .welcome: WelcomeView()
            case .locked: UnlockView()
            case .unlocked: MainView()
            }
        }
        .onContinueUserActivity(ASCredentialExchangeActivity) { activity in
            if let token = activity.userInfo?[ASCredentialImportToken] as? UUID { model.receiveTransfer(token: token) }
        }
        .alert("Your account is deleted", isPresented: $model.hasKeysLeft) {
            Button("OK") {}
        } message: {
            Text(
                "The key server of your organization still has your keys. Ask your administrator to delete them. Until then, you can’t set up a new account there."
            )
        }
    }
}

/// Every action of the toolbar is also here.
struct AppCommands: Commands {
    let model: AppModel
    #if os(macOS)
        @Environment(\.openWindow) private var openWindow
    #endif

    private var item: VaultItem? { model.selectedItem }

    var body: some Commands {
        #if os(macOS)
            CommandGroup(replacing: .appInfo) {
                Button("About Clam", systemImage: "info.circle") { openWindow(id: AboutWindow.id) }
            }
        #endif
        CommandGroup(after: .appSettings) {
            Button("Lock", systemImage: "lock") { model.lock(byUser: true) }
                .keyboardShortcut("l", modifiers: [.command, .shift])
                .disabled(!model.isUnlocked)
        }
        CommandGroup(replacing: .newItem) {
            Button("New Login", systemImage: "plus") { model.newItem(.login) }
                .keyboardShortcut("n")
                .disabled(!model.canCreate)
            Menu("New Item") {
                ForEach(ItemKind.creatable) { kind in
                    Button(kind.title, systemImage: kind.symbol) { model.newItem(kind) }
                }
            }
            .disabled(!model.canCreate)
            Button("New Vault…", systemImage: "folder.badge.plus") { model.sheet = .newVault }
                .disabled(!model.isUnlocked)
            Menu("Vault") {
                if let vault = model.openVault { VaultActions(vault: vault, model: model) }
            }
            .disabled(model.openVault == nil)
            Button("New Contact…", systemImage: "person.badge.plus") { model.sheet = .addContact }
                .disabled(!model.isUnlocked)
            Divider()
            Button("Generate Password…", systemImage: "dice") { model.sheet = .generator }
                .disabled(!model.isUnlocked)
            Button("Check Passwords…", systemImage: "checkmark.shield") { model.sheet = .passwordCheck }
                .disabled(!model.isUnlocked)
            Divider()
            Button("Import…", systemImage: "square.and.arrow.down") { model.isImporting = true }
                .disabled(!model.canCreate)
            Button("Export…", systemImage: "square.and.arrow.up") { model.sheet = .export }
                .disabled(!model.isUnlocked)
            Divider()
            Button("Sync Now", systemImage: "arrow.triangle.2.circlepath") { model.sync() }
                .keyboardShortcut("r")
                .disabled(!model.isUnlocked)
        }
        SidebarCommands()
        CommandMenu("Item") {
            Button("Copy Username", systemImage: "person") { model.copy("username") }
                .keyboardShortcut("u", modifiers: [.command, .shift])
                .disabled(item?.text("username") == nil)
            Button("Copy Password", systemImage: "key") { model.copy("password") }
                .keyboardShortcut("c", modifiers: [.command, .shift])
                .disabled(item?.text("password") == nil)
            Button("Copy One-Time Code", systemImage: "clock") { model.copyCode() }
                .keyboardShortcut("t", modifiers: [.command, .shift])
                .disabled(item?.text("totp") == nil)
            Divider()
            Button("Edit", systemImage: "pencil") { model.editSelectedItem() }
                .keyboardShortcut("e")
                .disabled(item.map(model.canEdit) != true)
            Button("Restore", systemImage: "arrow.uturn.backward") { model.restoreSelectedItems() }
                .disabled(!model.canRestoreSelection)
            // No shortcut: Command-Delete also deletes text. The list handles the Delete key.
            Button("Delete", systemImage: "trash") { model.deleteSelectedItems() }
                .disabled(!model.canEditSelection)
        }
    }
}
