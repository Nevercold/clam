import AuthenticationServices
import CryptoKit
import XCTest

@testable import VaultApp

final class CredentialTransferTests: ServerTests {
    private func field(
        _ value: String, _ type: ASImportableEditableField.FieldType = .string, label: String? = nil
    ) -> ASImportableEditableField {
        ASImportableEditableField(id: nil, fieldType: type, value: value, label: label)
    }

    private func item(
        _ title: String, _ credentials: [ASImportableCredential], subtitle: String? = nil, urls: [URL] = [],
        tags: [String] = []
    ) -> ASImportableItem {
        let date = Date(timeIntervalSince1970: 1_700_000_000)
        return ASImportableItem(
            id: Data(title.utf8), created: date, lastModified: date, title: title, subtitle: subtitle, favorite: false,
            scope: ASImportableCredentialScope(urls: urls, androidApps: []), credentials: credentials, tags: tags)
    }

    private func transfer(_ items: [ASImportableItem], collections: [ASImportableCollection] = []) -> CredentialTransfer {
        let account = ASImportableAccount(
            id: Data([1]), userName: "ada", email: "ada@example.org", fullName: nil, collections: collections,
            items: items)
        return CredentialTransfer(
            ASExportedCredentialData(
                accounts: [account], formatVersion: .v1, exporterRelyingPartyIdentifier: "example.org",
                exporterDisplayName: "Example", timestamp: .now))
    }

    private func passkey(_ key: Data) -> ASImportableCredential {
        .passkey(
            ASImportableCredential.Passkey(
                credentialID: Data([0xfb, 0xff, 3]), relyingPartyIdentifier: "example.org", userName: "ada",
                userDisplayName: "Ada", userHandle: Data([7]), key: key))
    }

    private func customs(_ item: VaultItem) -> [String: String] {
        item.fields.reduce(into: [:]) { result, field in
            if case .custom(let label, let text, let hidden) = field.value { result[label] = hidden ? "*" + text : text }
        }
    }

    func testTheSystemOffersTheApp() throws {
        let types = Bundle.main.object(forInfoDictionaryKey: "NSUserActivityTypes") as? [String]
        XCTAssertEqual(types?.contains(ASCredentialExchangeActivity), true)
        let plugIns = try XCTUnwrap(Bundle.main.builtInPlugInsURL)
        let autoFill = try XCTUnwrap(Bundle(url: plugIns.appending(path: "AutoFill.appex")))
        let info = autoFill.object(forInfoDictionaryKey: "NSExtension") as? [String: Any]
        let attributes = info?["NSExtensionAttributes"] as? [String: Any]
        let capabilities = attributes?["ASCredentialProviderExtensionCapabilities"] as? [String: Any]
        XCTAssertEqual(capabilities?["SupportsCredentialExchange"] as? Bool, true)
        XCTAssertEqual(capabilities?["SupportedCredentialExchangeVersions"] as? [String], ["1.0"])
    }

    func testLoginsFromAnotherApp() async throws {
        let model = try openModel()
        let shared = try await model.perform { try $0.createVault(name: "Family") }
        model.place = .vault(shared)

        let secret = Data("12345678901234567890".utf8)
        let code = ASImportableCredential.TOTP(
            secret: secret, period: 30, digits: 8, userName: "ada & co", algorithm: .sha1, issuer: "Shop")
        let shop = item(
            "Shop",
            [
                .basicAuthentication(.init(userName: field("ada"), password: field("secret", .concealedString))),
                .basicAuthentication(.init(userName: field("ada"), password: field("old", .concealedString))),
                .totp(code), .note(.init(content: field("one"))), .note(.init(content: field("two"))),
                passkey(P256.Signing.PrivateKey().derRepresentation), passkey(Data([1, 2, 3])),
                .customFields(
                    .init(id: nil, label: nil, fields: [field("1234", .concealedString, label: "Door"), field("x")])),
            ],
            subtitle: "ada", urls: [try XCTUnwrap(URL(string: "https://example.org/login"))], tags: ["Work"])
        let link = ASImportableLinkedItem(item: shop.id, account: nil)
        let child = ASImportableCollection(
            id: Data([3]), created: nil, lastModified: nil, title: "Shops", subtitle: nil, items: [link],
            subcollections: [])
        let parent = ASImportableCollection(
            id: Data([2]), created: nil, lastModified: nil, title: "Home", subtitle: nil, items: [link],
            subcollections: [child])
        try await model.add(transfer([shop], collections: [parent]))

        XCTAssertEqual(model.transferResult, TransferResult(items: 1, unusablePasskeys: 1))
        let item = try XCTUnwrap(model.snapshot.items.first)
        XCTAssertEqual(model.vault(item.vaultId)?.isHome, true, "never into the vault that happens to be open")
        XCTAssertEqual(item.itemKind, .login)
        XCTAssertEqual(item.text("username"), "ada")
        XCTAssertEqual(item.text("password"), "secret")
        XCTAssertEqual(item.text("notes"), "one\n\ntwo")
        XCTAssertEqual(item.urls, ["https://example.org/login"])
        XCTAssertEqual(Set(item.tags), ["Work", "Home", "Home/Shops"])
        let settings = try XCTUnwrap(item.text("totp"))
        XCTAssertEqual(try oneTimeCode(settings: settings, unixSeconds: 59).code, "94287082")
        let extra = [
            String(localized: "Password"): "*old", "Door": "*1234", String(localized: "Field"): "x",
        ]
        XCTAssertEqual(customs(item), extra)
        XCTAssertEqual(item.fields.count { if case .passkey = $0.value { true } else { false } }, 1)

        model.lock()
        XCTAssertNil(model.transferResult)
    }

    func testOtherItemsFromAnotherApp() async throws {
        let model = try openModel()
        let card = ASImportableCredential.CreditCard(
            number: field("4111", .concealedString), fullName: field("Ada"), cardType: nil, verificationNumber: nil,
            pin: field("99"), expiryDate: field("2030-04", .yearMonth), validFrom: nil)
        let odd = ASImportableCredential.CreditCard(
            number: field("4222"), fullName: nil, cardType: nil, verificationNumber: nil, pin: nil,
            expiryDate: field("04/30"), validFrom: nil)
        let name = ASImportableCredential.PersonName(
            title: nil, given: field("Ada"), givenInformal: field("A"), given2: nil, surnamePrefix: field("van"),
            surname: field("Dijk"), surname2: nil, credentials: nil, generation: nil)
        let address = ASImportableCredential.Address(
            streetAddress: field("Main 1"), postalCode: nil, city: field("Bonn"), territory: nil, country: nil,
            telephone: nil)
        let key = ASImportableCredential.SSHKey(
            keyType: "ssh-ed25519", privateKey: Data([1, 2, 3]), keyComment: "laptop", creationDate: nil,
            expiryDate: nil, keyGenerationSource: nil)
        let network = ASImportableCredential.WiFi(
            ssid: field("Home"), networkSecurityType: nil, passphrase: field("wave"), hidden: nil)
        let api = ASImportableCredential.APIKey(
            key: field("k"), userName: nil, keyType: nil, url: nil, validFrom: nil, expiryDate: nil)
        let document = ASImportableCredential.IdentityDocument(
            issuingCountry: nil, documentNumber: field("L1"), identificationNumber: nil, nationality: nil,
            fullName: nil, birthDate: nil, birthPlace: nil, sex: nil, issueDate: nil, expiryDate: nil,
            issuingAuthority: nil)
        let passport = ASImportableCredential.Passport(
            issuingCountry: nil, passportType: nil, passportNumber: field("P1"), nationalIdentificationNumber: nil,
            nationality: nil, fullName: nil, birthDate: nil, birthPlace: nil, sex: nil, issueDate: nil,
            expiryDate: nil, issuingAuthority: nil)
        let license = ASImportableCredential.DriversLicense(
            fullName: nil, birthDate: nil, issueDate: nil, expiryDate: nil, issuingAuthority: nil, territory: nil,
            country: nil, licenseNumber: field("D1"), licenseClass: field("B"))
        let link = ASImportableLinkedItem(item: Data([1]), account: nil)
        try await model.add(
            transfer([
                item("Visa", [.creditCard(card), .creditCard(odd)], subtitle: "blue"),
                item("Me", [.personName(name), .address(address), .personName(name)]),
                item("Laptop", [.sshKey(key), .sshKey(key)]),
                item("Wi-Fi", [.wifi(network), .itemReference(.init(reference: link))]),
                item("Keys", [.apiKey(api)]),
                item("ID", [.identityDocument(document)]),
                item("Passport", [.passport(passport)]),
                item("License", [.driversLicense(license)]),
                item("Generated", [.generatedPassword(.init(password: "g"))]),
            ]))
        XCTAssertEqual(model.transferResult, TransferResult(items: 9, unusablePasskeys: 0))
        func find(_ title: String) throws -> VaultItem {
            try XCTUnwrap(model.snapshot.items.first { $0.title == title })
        }

        let visa = try find("Visa")
        XCTAssertEqual(visa.itemKind, .card)
        XCTAssertEqual(
            ["cc-number", "cc-name", "cc-exp-year", "cc-exp-month"].map(visa.text), ["4111", "Ada", "2030", "4"])
        let extra = [
            "PIN": "*99", String(localized: "Subtitle"): "blue", String(localized: "Number"): "*4222",
            String(localized: "Expiration Date"): "04/30",
        ]
        XCTAssertEqual(customs(visa), extra)
        let me = try find("Me")
        XCTAssertEqual(me.itemKind, .identity)
        XCTAssertEqual(
            ["given-name", "family-name", "address-line1", "address-level2"].map(me.text),
            ["Ada", "van Dijk", "Main 1", "Bonn"])
        XCTAssertEqual(customs(me)[String(localized: "Last Name")], "van Dijk")
        let laptop = try find("Laptop")
        XCTAssertEqual(laptop.itemKind, .sshKey)
        XCTAssertEqual(
            laptop.text("private-key"), "-----BEGIN PRIVATE KEY-----\nAQID\n-----END PRIVATE KEY-----\n")
        XCTAssertEqual(customs(laptop)[String(localized: "Comment")], "laptop")
        XCTAssertEqual(
            customs(try find("Wi-Fi")), [String(localized: "Network"): "Home", String(localized: "Password"): "*wave"])
        XCTAssertEqual(customs(try find("Keys")), [String(localized: "API Key"): "*k"])
        for (title, number) in [("ID", "L1"), ("Passport", "P1"), ("License", "D1")] {
            XCTAssertEqual(try find(title).itemKind, .note)
            XCTAssertEqual(customs(try find(title))[String(localized: "Document Number")], number)
        }
        XCTAssertEqual(try find("Generated").text("password"), "g")
    }

    /// What goes to another app and comes back is the same.
    func testItemsForAnotherApp() async throws {
        let model = try openModel()
        let key = P256.Signing.PrivateKey().derRepresentation
        let login = ASImportableCredential.BasicAuthentication(
            userName: field("ada"), password: field("secret", .concealedString))
        let code = ASImportableCredential.TOTP(
            secret: Data("1234567".utf8), period: 60, digits: 8, userName: "ada", algorithm: .sha256, issuer: "Shop")
        let shop = item(
            "Shop",
            [
                .basicAuthentication(login), .totp(code), passkey(key), .note(.init(content: field("one"))),
                .customFields(.init(id: nil, label: nil, fields: [field("1234", .concealedString, label: "Door")])),
            ],
            urls: [try XCTUnwrap(URL(string: "https://example.org/login"))], tags: ["Work"])
        let card = ASImportableCredential.CreditCard(
            number: field("4111", .concealedString), fullName: field("Ada"), cardType: field("Visa"),
            verificationNumber: field("123", .concealedString), pin: nil, expiryDate: field("2030-04", .yearMonth),
            validFrom: nil)
        let name = ASImportableCredential.PersonName(
            title: field("Dr."), given: field("Ada"), givenInformal: nil, given2: field("B"), surnamePrefix: nil,
            surname: field("Dijk"), surname2: nil, credentials: nil, generation: nil)
        let address = ASImportableCredential.Address(
            streetAddress: field("Main 1"), postalCode: field("53111"), city: field("Bonn"), territory: field("NRW"),
            country: field("DE"), telephone: field("1"))
        let sshKey = ASImportableCredential.SSHKey(
            keyType: "", privateKey: Data([1, 2, 3]), keyComment: nil, creationDate: nil, expiryDate: nil,
            keyGenerationSource: nil)
        try await model.add(
            transfer([
                shop, item("Visa", [.creditCard(card)]), item("Me", [.personName(name), .address(address)]),
                item("Laptop", [.sshKey(sshKey)]), item("Note", [.note(.init(content: field("text")))]),
            ]))
        var odd = ItemDraft(kind: .login, vaultId: model.vaultForNewItems)
        odd.title = "Odd"
        odd.texts = ["totp": "GEZDGNBVGY3TQOJQ"]
        odd.urls = [.init(url: ".*", rule: .regex), .init(url: "https://example.com")]
        try await model.save(odd)
        var old = ItemDraft(kind: .sshKey, vaultId: model.vaultForNewItems)
        old.title = "Old key"
        old.texts = ["private-key": "-----BEGIN OPENSSH PRIVATE KEY-----", "public-key": "ssh-ed25519 AAAA"]
        try await model.save(old)
        var expired = ItemDraft(kind: .card, vaultId: model.vaultForNewItems)
        expired.title = "Expired"
        expired.texts = ["cc-number": "4222", "cc-exp-year": "30"]
        try await model.save(expired)

        let contents = try await model.perform { try $0.exportItems(password: nil) }
        let data = try CredentialExport(contents).data(email: "ada@example.org")
        let account = try XCTUnwrap(data.accounts.first)
        XCTAssertEqual(account.items.count, 8)
        XCTAssertEqual(account.collections.map(\.title), ["Work"])
        XCTAssertEqual(account.collections.first?.items.count, 1)
        let credentials = try XCTUnwrap(account.items.first { $0.title == "Shop" }).credentials
        XCTAssertTrue(credentials.contains(.basicAuthentication(login)))
        XCTAssertTrue(credentials.contains(.totp(code)))
        XCTAssertTrue(credentials.contains(passkey(key)))
        let visa = try XCTUnwrap(account.items.first { $0.title == "Visa" })
        XCTAssertEqual(visa.credentials, [.creditCard(card)])
        let laptop = try XCTUnwrap(account.items.first { $0.title == "Laptop" })
        XCTAssertEqual(laptop.credentials, [.sshKey(sshKey)])

        let first = model.snapshot.items
        try await model.add(CredentialTransfer(data))
        XCTAssertEqual(model.transferResult, TransferResult(items: 8, unusablePasskeys: 0))
        for item in first where !["Old key", "Expired", "Odd"].contains(item.title) {
            let copy = try XCTUnwrap(
                model.snapshot.items.first { $0.title == item.title && $0.id != item.id }, item.title)
            XCTAssertEqual(copy.kind, item.kind)
            XCTAssertEqual(Set(copy.textNames), Set(item.textNames), item.title)
            for name in item.textNames { XCTAssertEqual(copy.text(name), item.text(name), "\(item.title) \(name)") }
            XCTAssertEqual(copy.text("notes"), item.text("notes"))
            XCTAssertEqual(copy.urls, item.urls)
            XCTAssertEqual(copy.tags, item.tags)
            XCTAssertEqual(customs(copy), customs(item))
        }
        let others = model.snapshot.items.filter { item in !first.contains { $0.id == item.id } }
        let oddCopy = try XCTUnwrap(others.first { $0.title == "Odd" })
        XCTAssertEqual(oddCopy.urls, ["https://example.com"])
        XCTAssertEqual(customs(oddCopy), [String(localized: "Address"): ".*"])
        XCTAssertEqual(
            try oneTimeCode(settings: oddCopy.text("totp") ?? "", unixSeconds: 59).code,
            try oneTimeCode(settings: "GEZDGNBVGY3TQOJQ", unixSeconds: 59).code)
        let oldCopy = try XCTUnwrap(others.first { $0.title == "Old key" })
        XCTAssertEqual(customs(oldCopy)[String(localized: "Private Key")], "*-----BEGIN OPENSSH PRIVATE KEY-----")
        XCTAssertEqual(customs(oldCopy)[String(localized: "Public Key")], "ssh-ed25519 AAAA")
        let expiredCopy = try XCTUnwrap(others.first { $0.title == "Expired" })
        XCTAssertEqual(customs(expiredCopy)[String(localized: "Expiration Year")], "30")
    }

    func testTransfersWaitUntilTheVaultIsOpen() async throws {
        let model = newModel()
        let token = UUID()
        model.receiveTransfer(token: token)
        XCTAssertEqual(model.transferToken, token)
        XCTAssertNil(model.errorMessage)
        model.open(try register("ada"))
        XCTAssertNil(model.transferToken)
        // The system does not know this token.
        try await wait("the error") { model.errorMessage != nil }
        XCTAssertTrue(model.snapshot.items.isEmpty)
    }
}
