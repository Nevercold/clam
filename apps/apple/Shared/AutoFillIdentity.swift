import AuthenticationServices

/// Tells the system for which websites there are logins, so that it can suggest
/// them. It learns user names and addresses, but no passwords.
enum AutoFillIdentity {
    static func update(with items: [VaultItem]) async {
        guard Storage.group != nil else { return }
        let store = ASCredentialIdentityStore.shared
        guard await store.state().isEnabled else { return }
        try? await store.replaceCredentialIdentities(items.flatMap(identities))
    }

    /// Waits for a moment, because the extension may end right afterwards. The
    /// system does not always answer, and the app adds it later in any case.
    static func add(_ passkey: Passkey) async {
        let (answers, answer) = AsyncStream.makeStream(of: Never.self)
        Task {
            let store = ASCredentialIdentityStore.shared
            if await store.state().isEnabled {
                try? await store.saveCredentialIdentities([identity(of: passkey, record: nil)])
            }
            answer.finish()
        }
        Task {
            try? await Task.sleep(for: .seconds(2))
            answer.finish()
        }
        for await _ in answers {}
    }

    /// Doesn't wait, because the system may never answer while AutoFill is off.
    static func removeAll() {
        guard Storage.group != nil else { return }
        Task {
            let store = ASCredentialIdentityStore.shared
            guard await store.state().isEnabled else { return }
            try? await store.removeAllCredentialIdentities()
        }
    }

    static func recordIdentifier(of item: VaultItem) -> String {
        "\(item.vaultId)/\(item.id)"
    }

    private static func identity(of passkey: Passkey, record: String?) -> ASPasskeyCredentialIdentity {
        ASPasskeyCredentialIdentity(
            relyingPartyIdentifier: passkey.relyingParty, userName: passkey.userName,
            credentialID: passkey.id, userHandle: passkey.userHandle, recordIdentifier: record
        )
    }

    static func identities(of item: VaultItem) -> [any ASCredentialIdentity] {
        guard item.deletedAt == nil else { return [] }
        let record = recordIdentifier(of: item)
        let passkeys = item.passkeys.map { identity(of: $0, record: record) }
        guard item.itemKind == .login else { return passkeys }
        let user = item.text("username") ?? ""
        return passkeys + services(of: item).flatMap { service, host -> [any ASCredentialIdentity] in
            var identities: [any ASCredentialIdentity] = []
            if item.text("password") != nil {
                identities.append(
                    ASPasswordCredentialIdentity(serviceIdentifier: service, user: user, recordIdentifier: record)
                )
            }
            if item.text("totp") != nil {
                // The system also suggests codes of other hosts of the domain,
                // and shows nothing but this.
                let name = host ?? item.title
                let label = user.isEmpty ? name : "\(name) (\(user))"
                identities.append(
                    ASOneTimeCodeCredentialIdentity(serviceIdentifier: service, label: label, recordIdentifier: record)
                )
            }
            return identities
        }
    }

    /// The system suggests a login on all hosts of a domain. With several of
    /// them, the same login would be in the list several times. The host is nil
    /// if there are several.
    private static func services(of item: VaultItem) -> [(service: ASCredentialServiceIdentifier, host: String?)] {
        var known: [(url: String, service: ASCredentialServiceIdentifier, host: String?)] = []
        for field in item.fields {
            guard case .url(let url, let rule) = field.value, let service = service(url, rule) else { continue }
            let host = URL(string: service.identifier)?.host() ?? service.identifier
            if let index = known.firstIndex(where: { urlMatches(url: $0.url, rule: .domain, target: url) }) {
                if known[index].host != host { known[index].host = nil }
            } else {
                known.append((url, service, host))
            }
        }
        return known.map { ($0.service, $0.host) }
    }

    /// The system stores this without encryption, and the rest of an address can
    /// contain secrets.
    static func service(_ text: String, _ rule: UrlRule) -> ASCredentialServiceIdentifier? {
        let text = text.contains("://") ? text : "https://\(text)"
        guard let url = URL(string: text), let scheme = url.scheme?.lowercased(), let host = url.host(),
            ["http", "https"].contains(scheme)
        else { return nil }
        return switch rule {
        case .exactHost: ASCredentialServiceIdentifier(identifier: "\(scheme)://\(host)", type: .URL)
        case .domain: ASCredentialServiceIdentifier(identifier: host, type: .domain)
        case .regex: nil
        }
    }
}
