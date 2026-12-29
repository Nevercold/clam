import XCTest

@testable import VaultApp

@MainActor
final class ItemTests: XCTestCase {
    private func item(kind: String = "login", title: String = "Router", _ fields: [Field] = []) -> VaultItem {
        VaultItem(id: "1", vaultId: "v", kind: kind, title: title, fields: fields, deletedAt: nil)
    }

    private func text(_ name: String, _ text: String) -> Field { Field(name: name, value: .text(text: text)) }

    func testKinds() {
        XCTAssertEqual(item(kind: "something new").itemKind, .other)
        for kind in ItemKind.allCases {
            XCTAssertEqual(item(kind: kind.rawValue).itemKind, kind)
            for title in [kind.title, kind.newTitle, kind.pluralTitle] {
                XCTAssertFalse(String(localized: title).isEmpty)
            }
            XCTAssertNotNil(UIImage(systemName: kind.symbol))
            XCTAssertEqual(ItemKind.creatable.contains(kind), kind != .other)
        }
    }

    func testEveryFieldHasALabel() {
        let more = [
            "notes", "cc-type", "honorific-prefix", "additional-name", "address-line3", "address-level1", "fingerprint",
        ]
        for name in ItemKind.allCases.flatMap(\.fieldNames) + more {
            XCTAssertNotEqual(FieldName.label(name), name)
        }
        XCTAssertEqual(FieldName.label("x-unknown"), "x-unknown")
    }

    func testSubtitleAndSearch() {
        let url = Field(name: "url.1", value: .url(url: "https://Router.example", rule: .domain))
        let tag = Field(name: "tag.Home", value: .tag(name: "Home"))
        let login = item([text("notes", "secret"), text("x-pin", "1"), text("password", "p"), url, tag])
        XCTAssertEqual(login.subtitle, "https://Router.example")
        XCTAssertEqual(login.textNames, ["password", "x-pin"])
        XCTAssertTrue(login.matches(""))
        XCTAssertTrue(login.matches("home  ROUT"))
        XCTAssertFalse(login.matches("home secret"))
        XCTAssertEqual(item([text("username", ""), text("email", "a@b")]).subtitle, "a@b")
        XCTAssertEqual(item().subtitle, String(localized: ItemKind.login.title))
    }

    func testDraftsOnlyContainChanges() throws {
        let passkey = Field(
            name: "passkey.1",
            value: .passkey(
                credentialId: Data([1]), rpId: "example.org", userName: "ada", userHandle: Data([2]), createdAt: 1000))
        let attachment = Field(name: "attachment.1", value: .attachment(fileName: "a.txt", size: 1))
        let custom = Field(name: "custom.1", value: .custom(label: "PIN", text: "1", hidden: true))
        let url = Field(name: "url.1", value: .url(url: "example.org", rule: .regex))
        let tag = Field(name: "tag.Home", value: .tag(name: "Home"))
        let old = item([text("username", "ada"), text("password", "p"), passkey, attachment, custom, url, tag])
        XCTAssertEqual(old.passkeys.first?.created, Date(timeIntervalSince1970: 1))

        var draft = ItemDraft(old)
        XCTAssertTrue(draft.isValid)
        XCTAssertTrue(draft.changes.fields.isEmpty && draft.changes.removed.isEmpty)
        draft.title = "Gateway "
        draft.texts["password"] = ""
        draft.customs[0].text = "2"
        draft.urls.append(.init(url: " "))
        draft.passkeys = []
        draft.folders = ["Work"]
        let changes = draft.changes
        XCTAssertEqual(Set(changes.fields.map(\.name)), ["title", "custom.1", "tag.Work"])
        XCTAssertEqual(Set(changes.removed), ["password", "passkey.1", "tag.Home"])

        var new = ItemDraft(kind: .login, vaultId: "v")
        XCTAssertFalse(new.isValid, "without a title")
        new.title = "Shop"
        new.texts["totp"] = "?"
        XCTAssertFalse(new.isValid)
        new.texts["totp"] = "GEZDGNBVGY3TQOJQ"
        XCTAssertTrue(new.isValid)
        XCTAssertEqual(Set(new.changes.fields.map(\.name)), ["title", "type", "totp"])
        XCTAssertTrue(ItemDraft(kind: .note, vaultId: "").urls.isEmpty)
    }

    func testAttachmentNamesHaveNoPath() throws {
        func name(_ fileName: String) throws -> String {
            let field = Field(name: "attachment.1", value: .attachment(fileName: fileName, size: 1))
            let attachment = try XCTUnwrap(Attachment(field))
            _ = attachment.icon
            return attachment.safeName
        }
        XCTAssertEqual(try name("photo.png"), "photo.png")
        XCTAssertEqual(try name("../../Library/x"), "x")
        for unsafe in ["", "/", ".", "..", "a/.."] {
            XCTAssertEqual(try name(unsafe), String(localized: "Attachment"))
        }
        XCTAssertNil(Attachment(text("notes", "x")))
    }

    func testRoles() {
        func vault(_ role: Role, organization: String? = nil) -> Vault {
            Vault(
                id: "v", name: "Personal", role: role, isHome: false, organizationId: organization, mayExport: true,
                isAvailable: true, hasChanges: false, needsNewKey: false, members: [])
        }
        XCTAssertEqual(vault(.owner).title, "Personal")
        XCTAssertTrue(vault(.owner).canDelete && vault(.owner).canManage)
        XCTAssertFalse(vault(.manage).canDelete)
        XCTAssertTrue(vault(.manage, organization: "o").canDelete)
        XCTAssertFalse(vault(.write).canManage)
    }
}
