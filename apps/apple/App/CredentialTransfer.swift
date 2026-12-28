import AuthenticationServices
import CryptoKit

/// The items that another password manager hands over through the system. They
/// are written as a JSON export, which the core library can import.
struct CredentialTransfer {
    private struct File: Encodable {
        var folders: [Folder] = []
        var items: [Entry] = []
    }

    private struct Folder: Encodable {
        let id: String
        let name: String
    }

    fileprivate struct Entry: Encodable {
        var type = Kind.note.rawValue
        var name: String
        var notes: String?
        var collectionIds: [String] = []
        var login = Login()
        var card: [String: String] = [:]
        var identity: [String: String] = [:]
        var sshKey: [String: String] = [:]
        var fields: [Custom] = []
    }

    fileprivate struct Login: Encodable {
        var uris: [Uri] = []
        var username: String?
        var password: String?
        var totp: String?
        var fido2Credentials: [Passkey] = []
    }

    fileprivate struct Uri: Encodable {
        let uri: String
    }

    fileprivate struct Passkey: Encodable {
        let credentialId: String
        let keyValue: String
        let rpId: String
        let userHandle: String
        let userName: String
        let userDisplayName: String
        let creationDate: String?
    }

    fileprivate struct Custom: Encodable {
        let name: String
        let value: String
        let type: Int
    }

    fileprivate enum Kind: Int {
        case login = 1
        case note, card, identity, sshKey
    }

    private var file = File()

    /// Passkeys with a kind of key that is not supported.
    private(set) var unusablePasskeys = 0

    init(_ data: ASExportedCredentialData) {
        for account in data.accounts {
            var names: [Data: Set<String>] = [:]
            for collection in account.collections {
                Self.collect(collection, parent: nil, into: &names)
            }
            for item in account.items {
                add(item, tags: names[item.id, default: []].union(item.tags))
            }
        }
    }

    func encoded() throws -> Data {
        try JSONEncoder().encode(file)
    }

    private static func collect(
        _ collection: ASImportableCollection, parent: String?, into names: inout [Data: Set<String>]
    ) {
        let name = [parent, collection.title].compactMap(\.self).joined(separator: "/")
        for link in collection.items {
            names[link.item, default: []].insert(name)
        }
        for child in collection.subcollections {
            collect(child, parent: name, into: &names)
        }
    }

    private mutating func add(_ item: ASImportableItem, tags: Set<String>) {
        var entry = Entry(name: item.title)
        entry.login.uris = item.scope?.urls.map { Uri(uri: $0.absoluteString) } ?? []
        for credential in item.credentials {
            if case .passkey(let passkey) = credential {
                if let passkey = Passkey(passkey, created: item.created) {
                    entry.login.fido2Credentials.append(passkey)
                } else {
                    unusablePasskeys += 1
                }
            } else {
                entry.add(credential)
            }
        }
        if let subtitle = item.subtitle, subtitle != entry.login.username {
            entry.add(subtitle, label: String(localized: "Subtitle"))
        }
        entry.type = Kind(item.credentials).rawValue
        for tag in tags.sorted() where !tag.isEmpty {
            entry.collectionIds.append(tag)
            if !file.folders.contains(where: { $0.id == tag }) {
                file.folders.append(Folder(id: tag, name: tag))
            }
        }
        file.items.append(entry)
    }
}

extension CredentialTransfer.Kind {
    /// Notes and other fields can be part of every kind of item.
    fileprivate init(_ credentials: [ASImportableCredential]) {
        var kinds: Set<Self> = []
        for credential in credentials {
            switch credential {
            case .basicAuthentication, .passkey, .totp, .generatedPassword: kinds.insert(.login)
            case .creditCard: kinds.insert(.card)
            case .sshKey: kinds.insert(.sshKey)
            case .address, .personName: kinds.insert(.identity)
            default: break
            }
        }
        self = [.login, .card, .sshKey, .identity].first(where: kinds.contains) ?? .note
    }
}

extension CredentialTransfer.Passkey {
    fileprivate init?(_ passkey: ASImportableCredential.Passkey, created: Date?) {
        guard let key = try? P256.Signing.PrivateKey(derRepresentation: passkey.key) else { return nil }
        credentialId = "b64." + passkey.credentialID.base64EncodedURL
        keyValue = key.derRepresentation.base64EncodedURL
        rpId = passkey.relyingPartyIdentifier
        userHandle = passkey.userHandle.base64EncodedURL
        userName = passkey.userName
        userDisplayName = passkey.userDisplayName
        creationDate = created?.formatted(.iso8601)
    }
}

extension CredentialTransfer.Entry {
    fileprivate mutating func add(_ value: String?, label: String, hidden: Bool = false) {
        guard let value, !value.isEmpty else { return }
        fields.append(CredentialTransfer.Custom(name: label, value: value, type: hidden ? 1 : 0))
    }

    /// Keeps the label from the other app.
    private mutating func add(
        _ field: ASImportableEditableField?, _ label: LocalizedStringResource, hidden: Bool = false
    ) {
        guard let field else { return }
        let name = field.label.flatMap { $0.isEmpty ? nil : $0 } ?? String(localized: label)
        add(field.value, label: name, hidden: hidden || field.fieldType == .concealedString)
    }

    /// An item has one username, one password and one code. Others are kept
    /// as additional fields.
    private mutating func set(
        _ path: WritableKeyPath<Self, String?>, to value: String?, label: LocalizedStringResource, hidden: Bool
    ) {
        guard let value, !value.isEmpty, value != self[keyPath: path] else { return }
        if self[keyPath: path] == nil {
            self[keyPath: path] = value
        } else {
            add(value, label: String(localized: label), hidden: hidden)
        }
    }

    private mutating func set(
        _ path: WritableKeyPath<Self, [String: String]>, _ name: String, to field: ASImportableEditableField?,
        label: LocalizedStringResource, hidden: Bool = false
    ) {
        guard let field, !field.value.isEmpty else { return }
        if self[keyPath: path][name] == nil {
            self[keyPath: path][name] = field.value
        } else {
            add(field, label, hidden: hidden)
        }
    }

    fileprivate mutating func add(_ credential: ASImportableCredential) {
        switch credential {
        case .basicAuthentication(let login):
            set(\.login.username, to: login.userName?.value, label: "Username", hidden: false)
            set(\.login.password, to: login.password?.value, label: "Password", hidden: true)
        case .generatedPassword(let generated):
            set(\.login.password, to: generated.password, label: "Password", hidden: true)
        case .totp(let code):
            set(\.login.totp, to: code.settings, label: "One-Time Code", hidden: true)
        case .note(let note):
            if !note.content.value.isEmpty {
                notes = [notes, note.content.value].compactMap(\.self).joined(separator: "\n\n")
            }
        case .creditCard(let card): add(card)
        case .personName(let name): add(name)
        case .address(let address):
            set(\.identity, "address1", to: address.streetAddress, label: "Address")
            set(\.identity, "postalCode", to: address.postalCode, label: "Postal Code")
            set(\.identity, "city", to: address.city, label: "City")
            set(\.identity, "state", to: address.territory, label: "State")
            set(\.identity, "country", to: address.country, label: "Country")
            set(\.identity, "phone", to: address.telephone, label: "Phone")
        case .sshKey(let key): add(key)
        case .wifi(let network):
            add(network.ssid, "Network")
            add(network.passphrase, "Password", hidden: true)
            add(network.networkSecurityType, "Security")
            add(network.hidden, "Hidden Network")
        case .apiKey(let key):
            add(key.key, "API Key", hidden: true)
            add(key.userName, "Username")
            add(key.keyType, "Type")
            add(key.url, "Address")
            add(key.validFrom, "Valid From")
            add(key.expiryDate, "Expiration Date")
        case .customFields(let custom):
            for field in custom.fields { add(field, "Field") }
        case .identityDocument(let document):
            add(document.documentNumber, "Document Number")
            add(document.identificationNumber, "Identification Number")
            add(document.fullName, "Name")
            add(document.birthDate, "Date of Birth")
            add(document.birthPlace, "Place of Birth")
            add(document.sex, "Sex")
            add(document.nationality, "Nationality")
            add(document.issueDate, "Issue Date")
            add(document.expiryDate, "Expiration Date")
            add(document.issuingAuthority, "Issuing Authority")
            add(document.issuingCountry, "Issuing Country")
        case .passport(let passport):
            add(passport.passportNumber, "Document Number")
            add(passport.passportType, "Type")
            add(passport.nationalIdentificationNumber, "Identification Number")
            add(passport.fullName, "Name")
            add(passport.birthDate, "Date of Birth")
            add(passport.birthPlace, "Place of Birth")
            add(passport.sex, "Sex")
            add(passport.nationality, "Nationality")
            add(passport.issueDate, "Issue Date")
            add(passport.expiryDate, "Expiration Date")
            add(passport.issuingAuthority, "Issuing Authority")
            add(passport.issuingCountry, "Issuing Country")
        case .driversLicense(let license):
            add(license.licenseNumber, "Document Number")
            add(license.licenseClass, "License Class")
            add(license.fullName, "Name")
            add(license.birthDate, "Date of Birth")
            add(license.issueDate, "Issue Date")
            add(license.expiryDate, "Expiration Date")
            add(license.issuingAuthority, "Issuing Authority")
            add(license.territory, "State")
            add(license.country, "Country")
        case .passkey, .itemReference: break
        @unknown default: break
        }
    }

    private mutating func add(_ card: ASImportableCredential.CreditCard) {
        set(\.card, "number", to: card.number, label: "Number", hidden: true)
        set(\.card, "cardholderName", to: card.fullName, label: "Name on Card")
        set(\.card, "brand", to: card.cardType, label: "Brand")
        set(\.card, "code", to: card.verificationNumber, label: "Security Code", hidden: true)
        add(card.pin, "PIN", hidden: true)
        add(card.validFrom, "Valid From")
        // 2030-04
        let parts = card.expiryDate?.value.split(separator: "-") ?? []
        if parts.count == 2, parts[0].count == 4, let month = Int(parts[1]), self.card["expYear"] == nil {
            self.card["expYear"] = String(parts[0])
            self.card["expMonth"] = String(month)
        } else {
            add(card.expiryDate, "Expiration Date")
        }
    }

    private mutating func add(_ name: ASImportableCredential.PersonName) {
        set(\.identity, "title", to: name.title, label: "Prefix")
        set(\.identity, "firstName", to: name.given, label: "First Name")
        set(\.identity, "middleName", to: name.given2, label: "Middle Name")
        let surname = [name.surnamePrefix, name.surname, name.surname2].compactMap(\.?.value).filter { !$0.isEmpty }
        if identity["lastName"] == nil, !surname.isEmpty {
            identity["lastName"] = surname.joined(separator: " ")
        } else {
            add(surname.joined(separator: " "), label: String(localized: "Last Name"))
        }
        add(name.givenInformal, "Nickname")
        add(name.generation, "Suffix")
        add(name.credentials, "Degrees")
    }

    private mutating func add(_ key: ASImportableCredential.SSHKey) {
        let text = String(data: key.privateKey, encoding: .utf8).flatMap { $0.hasPrefix("-----BEGIN") ? $0 : nil }
        let pem = text ?? key.privateKey.pem
        if sshKey["privateKey"] == nil {
            sshKey["privateKey"] = pem
        } else {
            add(pem, label: String(localized: "Private Key"), hidden: true)
        }
        add(key.keyComment, label: String(localized: "Comment"))
        add(key.creationDate, "Issue Date")
        add(key.expiryDate, "Expiration Date")
        add(key.keyGenerationSource, "Source")
    }
}

extension ASImportableCredential.TOTP {
    fileprivate var settings: String {
        var uri = URLComponents()
        uri.scheme = "otpauth"
        uri.host = "totp"
        uri.path = "/" + [issuer, userName].compactMap(\.self).filter { !$0.isEmpty }.joined(separator: ":")
        let algorithm =
            switch algorithm {
            case .sha256: "SHA256"
            case .sha512: "SHA512"
            default: "SHA1"
            }
        uri.queryItems = [
            URLQueryItem(name: "secret", value: secret.base32),
            URLQueryItem(name: "algorithm", value: algorithm),
            URLQueryItem(name: "digits", value: String(digits)),
            URLQueryItem(name: "period", value: String(period)),
        ]
        if let issuer, !issuer.isEmpty { uri.queryItems?.append(URLQueryItem(name: "issuer", value: issuer)) }
        return uri.string ?? secret.base32
    }
}

extension Data {
    fileprivate var base64EncodedURL: String {
        base64EncodedString()
            .replacing("+", with: "-")
            .replacing("/", with: "_")
            .replacing("=", with: "")
    }

    fileprivate var base32: String {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        var text = ""
        var buffer = 0
        var bits = 0
        for byte in self {
            buffer = (buffer << 8 | Int(byte)) & 0xfff
            bits += 8
            while bits >= 5 {
                bits -= 5
                text.append(alphabet[buffer >> bits & 31])
            }
        }
        if bits > 0 { text.append(alphabet[buffer << (5 - bits) & 31]) }
        return text
    }

    /// PKCS #8 as text
    fileprivate var pem: String {
        let lines = base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN PRIVATE KEY-----\n\(lines)\n-----END PRIVATE KEY-----\n"
    }
}
