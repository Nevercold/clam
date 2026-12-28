// Fills in TestFlight through the App Store Connect API. The Makefile calls it.
//
//   testflight.swift status
//   testflight.swift info <description.md>    what testers read about the app
//   testflight.swift notes <notes.md>         waits for the newest build, sets
//                                             "What to Test" and adds it to the groups
//
// The files have one section "## <locale>" for each language. The environment has
// ASC_KEY_ID, ASC_ISSUER_ID and ASC_KEY_PATH, and optionally FEEDBACK_EMAIL,
// PLATFORM (iOS or macOS), SINCE (only builds uploaded after this time count) and
// EXTERNAL=1 (also submits the build for the beta review and adds it to external
// groups).
import CryptoKit
import Foundation

let bundleID = "digital.wltr.vault"
let environment = ProcessInfo.processInfo.environment

struct Failure: Error, CustomStringConvertible {
    let description: String
}

func setting(_ name: String) throws -> String {
    guard let value = environment[name], !value.isEmpty else { throw Failure(description: "\(name) is missing") }
    return value
}

func sections(of path: String) throws -> [(locale: String, text: String)] {
    try String(contentsOfFile: path, encoding: .utf8).components(separatedBy: "\n## ").dropFirst().map {
        let parts = $0.split(separator: "\n", maxSplits: 1)
        let text = parts.count > 1 ? parts[1].trimmingCharacters(in: .whitespacesAndNewlines) : ""
        let locale = parts[0].trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty, text.count <= 4000 else {
            throw Failure(description: "\(path): \(locale) has \(text.count) characters, 1 to 4000 are allowed")
        }
        return (locale, text)
    }
}

// MARK: Requests

func base64URL(_ data: Data) -> String {
    data.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

func token() throws -> String {
    let path = NSString(string: try setting("ASC_KEY_PATH")).expandingTildeInPath
    let key = try P256.Signing.PrivateKey(pemRepresentation: String(contentsOfFile: path, encoding: .utf8))
    let now = Int(Date().timeIntervalSince1970)
    let header = try JSONSerialization.data(
        withJSONObject: ["alg": "ES256", "kid": try setting("ASC_KEY_ID"), "typ": "JWT"])
    let claims = try JSONSerialization.data(
        withJSONObject: [
            "iss": try setting("ASC_ISSUER_ID"), "iat": now, "exp": now + 600, "aud": "appstoreconnect-v1",
        ])
    let input = base64URL(header) + "." + base64URL(claims)
    return input + "." + base64URL(try key.signature(for: Data(input.utf8)).rawRepresentation)
}

@discardableResult
func request(_ method: String, _ path: String, _ data: Any? = nil) async throws -> [String: Any] {
    var request = URLRequest(url: URL(string: "https://api.appstoreconnect.apple.com/v1/" + path)!)
    request.httpMethod = method
    request.setValue("Bearer " + (try token()), forHTTPHeaderField: "Authorization")
    if let data {
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject: ["data": data])
    }
    let (body, response) = try await URLSession.shared.data(for: request)
    let status = (response as? HTTPURLResponse)?.statusCode ?? 0
    guard (200..<300).contains(status) else {
        throw Failure(description: "\(method) \(path): HTTP \(status) \(String(decoding: body, as: UTF8.self))")
    }
    return (try? JSONSerialization.jsonObject(with: body) as? [String: Any]) ?? [:]
}

struct Resource {
    let id: String
    let attributes: [String: Any]

    subscript(name: String) -> String { attributes[name].map { "\($0)" } ?? "" }
    func flag(_ name: String) -> Bool { attributes[name] as? Bool ?? false }
}

func list(_ path: String) async throws -> [Resource] {
    let items = try await request("GET", path)["data"] as? [[String: Any]] ?? []
    return items.map { Resource(id: $0["id"] as? String ?? "", attributes: $0["attributes"] as? [String: Any] ?? [:]) }
}

/// Changes the text of a language, or adds the language.
func set(
    _ attributes: [String: Any], locale: String, in existing: [Resource], type: String, of owner: (String, String, String)
) async throws {
    if let current = existing.first(where: { $0["locale"] == locale }) {
        try await request("PATCH", "\(type)/\(current.id)", ["type": type, "id": current.id, "attributes": attributes])
    } else {
        let (name, kind, id) = owner
        try await request(
            "POST", type,
            [
                "type": type, "attributes": attributes.merging(["locale": locale]) { old, _ in old },
                "relationships": [name: ["data": ["type": kind, "id": id]]],
            ])
    }
}

// MARK: Steps

func app() async throws -> Resource {
    guard let app = try await list("apps?filter[bundleId]=\(bundleID)").first(where: { $0["bundleId"] == bundleID })
    else {
        throw Failure(description: "App Store Connect has no app with the bundle ID \(bundleID)")
    }
    return app
}

func builds(of app: Resource, for platform: String, limit: Int) async throws -> [Resource] {
    try await list(
        "builds?filter[app]=\(app.id)&filter[preReleaseVersion.platform]=\(platform)&sort=-uploadedDate&limit=\(limit)")
}

func status() async throws {
    let app = try await app()
    print("\(app["name"]) (\(app["primaryLocale"]))")
    for platform in ["IOS", "MAC_OS"] {
        for build in try await builds(of: app, for: platform, limit: 5) {
            let encryption = build["usesNonExemptEncryption"]
            print("  \(platform) build \(build["version"]): \(build["processingState"]), encryption \(encryption)")
        }
    }
    for group in try await list("betaGroups?filter[app]=\(app.id)&limit=50") {
        print("  group \(group["name"]): \(group.flag("isInternalGroup") ? "internal" : "external")")
    }
}

func setInfo(_ path: String) async throws {
    let app = try await app()
    let existing = try await list("apps/\(app.id)/betaAppLocalizations?limit=50")
    for (locale, text) in try sections(of: path) {
        var attributes: [String: Any] = ["description": text]
        if let email = environment["FEEDBACK_EMAIL"], !email.isEmpty { attributes["feedbackEmail"] = email }
        try await set(
            attributes, locale: locale, in: existing, type: "betaAppLocalizations", of: ("app", "apps", app.id))
        print("\(locale): description set")
    }
}

/// Apple needs some minutes to process an upload.
func newestBuild(of app: Resource) async throws -> Resource {
    let format = ISO8601DateFormatter()
    let since = environment["SINCE"].flatMap { format.date(from: $0) } ?? .distantPast
    let platform = environment["PLATFORM"] == "macOS" ? "MAC_OS" : "IOS"
    for _ in 0..<120 {
        if let build = try await builds(of: app, for: platform, limit: 1).first,
            let uploaded = format.date(from: build["uploadedDate"]), uploaded >= since
        {
            switch build["processingState"] {
            case "VALID": return build
            case "PROCESSING": break
            default: throw Failure(description: "build \(build["version"]) is \(build["processingState"])")
            }
        }
        try await Task.sleep(for: .seconds(30))
    }
    throw Failure(description: "Apple has not processed a new build within an hour")
}

func setNotes(_ path: String) async throws {
    let notes = try sections(of: path)
    let isExternal = environment["EXTERNAL"] == "1"
    let app = try await app()
    let build = try await newestBuild(of: app)
    let existing = try await list("builds/\(build.id)/betaBuildLocalizations")
    for (locale, text) in notes {
        try await set(
            ["whatsNew": text], locale: locale, in: existing, type: "betaBuildLocalizations",
            of: ("build", "builds", build.id))
    }
    print("build \(build["version"]): notes set")
    for group in try await list("betaGroups?filter[app]=\(app.id)&limit=50") {
        // Groups with access to all builds refuse single ones.
        if group.flag("hasAccessToAllBuilds") || !(group.flag("isInternalGroup") || isExternal) { continue }
        try await request(
            "POST", "betaGroups/\(group.id)/relationships/builds", [["type": "builds", "id": build.id]])
        print("build \(build["version"]): added to \(group["name"])")
    }
    guard isExternal else { return }
    try await request(
        "POST", "betaAppReviewSubmissions",
        [
            "type": "betaAppReviewSubmissions",
            "relationships": ["build": ["data": ["type": "builds", "id": build.id]]],
        ])
    print("build \(build["version"]): submitted for the beta review")
}

do {
    let arguments = Array(CommandLine.arguments.dropFirst())
    switch (arguments.first, arguments.count) {
    case ("status", 1): try await status()
    case ("info", 2): try await setInfo(arguments[1])
    case ("notes", 2): try await setNotes(arguments[1])
    default: throw Failure(description: "usage: testflight.swift status | info <file> | notes <file>")
    }
} catch {
    print("error: \(error)")
    exit(1)
}
