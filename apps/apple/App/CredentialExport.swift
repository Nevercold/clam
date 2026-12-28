import AuthenticationServices
import CryptoKit

/// Turns an export of the core library into what the system hands over to other
/// password managers.
struct CredentialExport: Decodable {
    private struct Folder: Decodable {
        let id: String
        let name: String
    }

    fileprivate struct Entry: Decodable {
        let id: String
        let folderId: String?
        let name: String?
        let notes: String?
        let login: Login?
        let card: [String: String?]?
        let identity: [String: String?]?
        let sshKey: [String: String?]?
        let fields: [Custom]?
    }

    fileprivate struct Login: Decodable {
        let uris: [Uri]?
        let username: String?
        let password: String?
        let totp: String?
        let fido2Credentials: [Passkey]?
    }

    fileprivate struct Uri: Decodable {
        let match: Int?
        let uri: String?
    }

    fileprivate struct Passkey: Decodable {
        let credentialId: String
        let keyValue: String
        let rpId: String
        let userHandle: String?
        let userName: String?
        let userDisplayName: String?
    }

    fileprivate struct Custom: Decodable {
        let name: String?
        let value: String?
        let type: Int
    }

    private let folders: [Folder]
    private let items: [Entry]

    init(_ contents: Data) throws {
        self = try JSONDecoder().decode(CredentialExport.self, from: contents)
    }

    func data(email: String) -> ASExportedCredentialData {
        let collections = folders.map { folder in
            ASImportableCollection(
                id: Data(folder.id.utf8), created: nil, lastModified: nil, title: folder.name, subtitle: nil,
                items: items.filter { $0.folderId == folder.id }.map {
                    ASImportableLinkedItem(item: Data($0.id.utf8), account: nil)
                },
                subcollections: [])
        }
        let account = ASImportableAccount(
            id: Data(SHA256.hash(data: Data(email.utf8))), userName: email, email: email, fullName: nil,
            collections: collections, items: items.map(\.item))
        return ASExportedCredentialData(
            accounts: [account], formatVersion: .v1, exporterRelyingPartyIdentifier: "wltr.digital",
            exporterDisplayName: "Clam", timestamp: .now)
    }
}

extension ASImportableEditableField {
    fileprivate init?(_ value: String??, _ type: FieldType = .string, label: String? = nil) {
        guard let value = value ?? nil, !value.isEmpty else { return nil }
        self.init(id: nil, fieldType: type, value: value, label: label)
    }
}

extension CredentialExport.Entry {
    fileprivate var item: ASImportableItem {
        var credentials: [ASImportableCredential] = []
        var others: [ASImportableEditableField] = []
        var urls: [URL] = []

        /// Everything without a place of its own.
        func keep(_ value: String??, _ label: LocalizedStringResource, hidden: Bool = false) {
            let type: ASImportableEditableField.FieldType = hidden ? .concealedString : .string
            ASImportableEditableField(value, type, label: String(localized: label)).map { others.append($0) }
        }

        if let login {
            let userName = ASImportableEditableField(login.username)
            let password = ASImportableEditableField(login.password, .concealedString)
            if userName != nil || password != nil {
                credentials.append(.basicAuthentication(.init(userName: userName, password: password)))
            }
            if let settings = login.totp, !settings.isEmpty {
                if let code = ASImportableCredential.TOTP(settings: settings) {
                    credentials.append(.totp(code))
                } else {
                    keep(settings, "One-Time Code", hidden: true)
                }
            }
            credentials += (login.fido2Credentials ?? []).compactMap(\.credential).map { .passkey($0) }
            for address in login.uris ?? [] {
                // Patterns are not addresses.
                if address.match != 4, let url = address.uri.flatMap(URL.init(string:)) {
                    urls.append(url)
                } else {
                    keep(address.uri, "Address")
                }
            }
        }
        if let card {
            var expiry: String?
            if let year = card["expYear"] ?? nil, let month = (card["expMonth"] ?? nil).flatMap(Int.init),
                year.count == 4, (1...12).contains(month)
            {
                expiry = "\(year)-\(month < 10 ? "0" : "")\(month)"
            } else {
                keep(card["expMonth"], "Expiration Month")
                keep(card["expYear"], "Expiration Year")
            }
            credentials.append(
                .creditCard(
                    .init(
                        number: .init(card["number"], .concealedString), fullName: .init(card["cardholderName"]),
                        cardType: .init(card["brand"]), verificationNumber: .init(card["code"], .concealedString),
                        pin: nil, expiryDate: .init(expiry, .yearMonth), validFrom: nil)))
        }
        if let identity {
            credentials.append(
                .personName(
                    .init(
                        title: .init(identity["title"]), given: .init(identity["firstName"]), givenInformal: nil,
                        given2: .init(identity["middleName"]), surnamePrefix: nil,
                        surname: .init(identity["lastName"]), surname2: nil, credentials: nil, generation: nil)))
            let lines = ["address1", "address2", "address3"].compactMap { identity[$0] ?? nil }.filter { !$0.isEmpty }
            credentials.append(
                .address(
                    .init(
                        streetAddress: .init(lines.joined(separator: "\n")), postalCode: .init(identity["postalCode"]),
                        city: .init(identity["city"]), territory: .init(identity["state"]),
                        country: .init(identity["country"]), telephone: .init(identity["phone"]))))
            keep(identity["email"], "Email")
            keep(identity["company"], "Company")
            keep(identity["username"], "Username")
        }
        if let sshKey {
            if let key = (sshKey["privateKey"] ?? nil).flatMap(Self.pkcs8) {
                credentials.append(
                    .sshKey(
                        .init(
                            keyType: (sshKey["publicKey"] ?? nil)?.split(separator: " ").first.map(String.init) ?? "",
                            privateKey: key, keyComment: nil, creationDate: nil, expiryDate: nil,
                            keyGenerationSource: nil)))
            } else {
                keep(sshKey["privateKey"], "Private Key", hidden: true)
            }
            keep(sshKey["publicKey"], "Public Key")
            keep(sshKey["keyFingerprint"], "Fingerprint")
        }
        if let content = ASImportableEditableField(notes) {
            credentials.append(.note(.init(content: content)))
        }
        others += (fields ?? []).compactMap {
            ASImportableEditableField($0.value, $0.type == 1 ? .concealedString : .string, label: $0.name)
        }
        if !others.isEmpty {
            credentials.append(.customFields(.init(id: nil, label: nil, fields: others)))
        }

        let scope = urls.isEmpty ? nil : ASImportableCredentialScope(urls: urls, androidApps: [])
        let (id, title) = (Data(id.utf8), name ?? "")
        if #available(iOS 26.1, macOS 26.1, *) {
            return ASImportableItem(
                id: id, title: title, subtitle: nil, favorite: false, scope: scope, credentials: credentials, tags: [])
        }
        return ASImportableItem(
            id: id, created: .now, lastModified: .now, title: title, subtitle: nil, favorite: false, scope: scope,
            credentials: credentials, tags: [])
    }

    /// Only keys in this format can be handed over as such.
    private static func pkcs8(_ pem: String) -> Data? {
        let lines = pem.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
        guard lines.first == "-----BEGIN PRIVATE KEY-----", lines.last == "-----END PRIVATE KEY-----" else { return nil }
        return Data(base64Encoded: lines.dropFirst().dropLast().joined())
    }
}

extension CredentialExport.Passkey {
    fileprivate var credential: ASImportableCredential.Passkey? {
        let id: Data? =
            if let uuid = UUID(uuidString: credentialId) {
                withUnsafeBytes(of: uuid.uuid) { Data($0) }
            } else {
                Data(base64EncodedURL: String(credentialId.dropFirst(4)))
            }
        guard let id, let key = Data(base64EncodedURL: keyValue), let user = Data(base64EncodedURL: userHandle ?? "")
        else { return nil }
        return .init(
            credentialID: id, relyingPartyIdentifier: rpId, userName: userName ?? "",
            userDisplayName: userDisplayName ?? "", userHandle: user, key: key)
    }
}

extension ASImportableCredential.TOTP {
    /// The core library knows which settings are valid.
    fileprivate init?(settings: String) {
        guard (try? oneTimeCode(settings: settings, unixSeconds: 0)) != nil else { return nil }
        let uri = settings.lowercased().hasPrefix("otpauth:") ? URLComponents(string: settings) : nil
        func value(_ name: String) -> String? {
            uri?.queryItems?.last { $0.name.lowercased() == name }?.value
        }
        guard let secret = Data(base32: uri == nil ? settings : value("secret") ?? "") else { return nil }
        let algorithm: Algorithm =
            switch value("algorithm")?.uppercased() {
            case "SHA256": .sha256
            case "SHA512": .sha512
            default: .sha1
            }
        let label = uri?.path.dropFirst().split(separator: ":", maxSplits: 1).map(String.init) ?? []
        self.init(
            secret: secret, period: value("period").flatMap(UInt16.init) ?? 30,
            digits: value("digits").flatMap(UInt16.init) ?? 6,
            userName: label.last?.trimmingCharacters(in: .whitespaces), algorithm: algorithm,
            issuer: value("issuer") ?? (label.count == 2 ? label[0] : nil))
    }
}

extension Data {
    fileprivate init?(base64EncodedURL text: String) {
        let text = text.replacing("-", with: "+").replacing("_", with: "/").replacing("=", with: "")
        self.init(base64Encoded: text + String(repeating: "=", count: (4 - text.count % 4) % 4))
    }

    /// Ignores spaces, dashes, case and padding.
    fileprivate init?(base32 text: String) {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        self.init()
        var buffer = 0
        var bits = 0
        for character in text.uppercased() where !" -=".contains(character) {
            guard let value = alphabet.firstIndex(of: character) else { return nil }
            buffer = (buffer << 5 | value) & 0xfff
            bits += 5
            if bits >= 8 {
                bits -= 8
                append(UInt8(buffer >> bits & 0xff))
            }
        }
    }
}
