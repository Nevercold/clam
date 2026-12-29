import SwiftUI
import UniformTypeIdentifiers

struct Folder: Identifiable, Equatable {
    let path: String
    var children: [Folder]

    var id: String { path }
    var name: String { path.split(separator: "/").last.map(String.init) ?? path }

    /// Also has the folders that only contain other folders.
    static func tree(of paths: some Sequence<String>) -> [Folder] {
        var all: Set<String> = []
        for path in paths {
            var parent = ""
            for part in path.split(separator: "/") {
                parent += parent.isEmpty ? String(part) : "/\(part)"
                all.insert(parent)
            }
        }
        let byParent = Dictionary(grouping: all) { path in
            path.lastIndex(of: "/").map { String(path[..<$0]) } ?? ""
        }
        func folders(in parent: String) -> [Folder] {
            (byParent[parent] ?? [])
                .map { Folder(path: $0, children: folders(in: $0)) }
                .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        }
        return folders(in: "")
    }

    /// This folder and all inside of it.
    var paths: [String] { [path] + children.flatMap(\.paths) }
}

extension AppModel {
    var folders: [Folder] {
        Folder.tree(of: snapshot.items.filter { $0.deletedAt == nil }.flatMap(\.folders))
    }

    func set(_ item: VaultItem, in folder: String, to isInside: Bool) {
        change([item]) { folders in
            folders.removeAll { $0 == folder }
            if isInside { folders.append(folder) }
        }
    }

    /// Takes the items out of the folder that is open.
    func move(_ items: [ItemReference], to folder: String) {
        let moved = snapshot.items.filter { items.contains(ItemReference($0)) }
        let source: String? = if case .folder(let open) = place { open } else { nil }
        guard source != folder else { return }
        change(moved) { folders in
            if let source { folders.removeAll { FolderPath.contains(source, $0) } }
            folders.append(folder)
        }
    }

    /// With a slash in the new name, the folder moves into another one.
    func renameFolder(_ old: String, to name: String) {
        let new = FolderPath.normalized(name)
        guard !new.isEmpty, new != old else { return }
        let renamed = { (path: String) in FolderPath.contains(old, path) ? new + path.dropFirst(old.count) : path }
        openFolders = Set(openFolders.map(renamed))
        if case .folder(let open) = place { place = .folder(renamed(open)) }
        change(items(in: old)) { $0 = $0.map(renamed) }
    }

    /// The items are kept.
    func deleteFolder(_ folder: String) {
        if case .folder(let open) = place, FolderPath.contains(folder, open) { place = .all }
        change(items(in: folder)) { $0.removeAll { FolderPath.contains(folder, $0) } }
    }

    private func items(in folder: String) -> [VaultItem] {
        snapshot.items.filter { $0.isIn(.folder(folder)) }
    }

    private func change(_ items: [VaultItem], _ edit: (inout [String]) -> Void) {
        let changes = items.filter(canEdit).map { item in
            var folders = item.folders
            edit(&folders)
            let new = FolderPath.fields(for: folders, replacing: item.tags)
            let old = FolderPath.fields(for: item.folders, replacing: item.tags)
            return (
                item: item, fields: new.filter { !old.contains($0) },
                removed: old.filter { !new.contains($0) }.map(\.name)
            )
        }.filter { !$0.fields.isEmpty || !$0.removed.isEmpty }
        guard !changes.isEmpty else { return }
        performAndSync { session in
            for (item, fields, removed) in changes {
                _ = try session.saveItem(vaultId: item.vaultId, id: item.id, fields: fields, removed: removed)
            }
        }
    }
}

/// An item that is dragged to a folder. Other apps can't read it.
struct ItemReference: Codable, Equatable, Transferable {
    let vaultId: String
    let id: String

    init(_ item: VaultItem) {
        vaultId = item.vaultId
        id = item.id
    }

    static var transferRepresentation: some TransferRepresentation {
        CodableRepresentation(contentType: .vaultItem).visibility(.ownProcess)
    }
}

extension UTType {
    fileprivate static let vaultItem = UTType(exportedAs: "digital.wltr.vault.item")
}

/// The folders in the sidebar.
struct FolderSection: View {
    @Environment(AppModel.self) private var model
    @State private var name = ""

    var body: some View {
        let folders = model.folders
        if !folders.isEmpty {
            Section("Folders") {
                ForEach(folders) { FolderRow(folder: $0) }
            }
            .onChange(of: model.folderToRename) { name = model.folderToRename ?? "" }
            .alert(
                "Rename Folder",
                isPresented: Binding { model.folderToRename != nil } set: { if !$0 { model.folderToRename = nil } }
            ) {
                TextField("Name", text: $name)
                Button("Cancel", role: .cancel) {}
                Button("Rename") {
                    if let folder = model.folderToRename { model.renameFolder(folder, to: name) }
                }
            } message: {
                FolderHint()
            }
            .alert(
                "Delete the folder “\(model.folderToDelete ?? "")”?",
                isPresented: Binding { model.folderToDelete != nil } set: { if !$0 { model.folderToDelete = nil } }
            ) {
                Button("Cancel", role: .cancel) {}
                Button("Delete") {
                    if let folder = model.folderToDelete { model.deleteFolder(folder) }
                }
            } message: {
                Text("Its items are kept. In shared vaults, the folder is also gone for the other members.")
            }
        }
    }
}

private struct FolderRow: View {
    let folder: Folder
    var level = 0
    @Environment(AppModel.self) private var model

    var body: some View {
        #if os(macOS)
            if folder.children.isEmpty {
                label
            } else {
                DisclosureGroup(isExpanded: isOpen) {
                    ForEach(folder.children) { FolderRow(folder: $0) }
                } label: {
                    label
                }
            }
        #else
            // Tapping a disclosure group opens it, but never selects it.
            label
            if isOpen.wrappedValue {
                ForEach(folder.children) { FolderRow(folder: $0, level: level + 1) }
            }
        #endif
    }

    private var isOpen: Binding<Bool> {
        Binding {
            model.openFolders.contains(folder.path)
        } set: { isOpen in
            if isOpen { model.openFolders.insert(folder.path) } else { model.openFolders.remove(folder.path) }
        }
    }

    private var label: some View {
        HStack {
            Label(folder.name, systemImage: "folder")
            #if os(iOS)
                if !folder.children.isEmpty {
                    Spacer()
                    Button("Folders in “\(folder.name)”", systemImage: "chevron.right") {
                        withAnimation { isOpen.wrappedValue.toggle() }
                    }
                    .labelStyle(.iconOnly)
                    .buttonStyle(.borderless)
                    .rotationEffect(.degrees(isOpen.wrappedValue ? 90 : 0))
                    .iconTarget()
                }
            #endif
        }
        .padding(.leading, CGFloat(level) * 20)
        .tag(Place.folder(folder.path))
        .contextMenu { FolderActions(folder: folder.path, model: model) }
        .dropDestination(for: ItemReference.self) { items, _ in
            model.move(items, to: folder.path)
            return true
        }
    }
}

struct FolderActions: View {
    let folder: String
    let model: AppModel

    var body: some View {
        Button("Rename…", systemImage: "pencil") { model.folderToRename = folder }
        Button("Delete…", systemImage: "trash") { model.folderToDelete = folder }
    }
}

private struct FolderHint: View {
    var body: some View {
        Text("With a slash, the folder is inside of another one, for example Private/Shops.")
    }
}

/// Contents of a menu that puts something into folders.
struct FolderChoices: View {
    let selection: [String]
    let set: (_ folder: String, _ isInside: Bool) -> Void
    let create: () -> Void
    @Environment(AppModel.self) private var model

    var body: some View {
        let known = Folder.tree(of: model.folders.flatMap(\.paths) + selection).flatMap(\.paths)
        ForEach(known, id: \.self) { folder in
            Toggle(folder, isOn: Binding { selection.contains(folder) } set: { set(folder, $0) })
        }
        if !known.isEmpty { Divider() }
        Button("New Folder…", systemImage: "folder.badge.plus", action: create)
    }
}

extension View {
    /// Asks for the name of a new folder.
    func newFolderAlert(isPresented: Binding<Bool>, create: @escaping (String) -> Void) -> some View {
        modifier(NewFolderAlert(isPresented: isPresented, create: create))
    }
}

private struct NewFolderAlert: ViewModifier {
    @Binding var isPresented: Bool
    let create: (String) -> Void
    @State private var name = ""

    func body(content: Content) -> some View {
        content.alert("New Folder", isPresented: $isPresented) {
            TextField("Name", text: $name)
            Button("Cancel", role: .cancel) { name = "" }
            Button("Create") {
                let folder = FolderPath.normalized(name)
                if !folder.isEmpty { create(folder) }
                name = ""
            }
        } message: {
            FolderHint()
        }
    }
}
