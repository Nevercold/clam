import XCTest

@testable import VaultApp

/// Answers instead of the websites.
private final class Websites: URLProtocol, @unchecked Sendable {
    enum Answer {
        case contents(Data)
        case redirect(String)
        case status(Int)
        case failure(URLError.Code)
    }

    private static let lock = NSLock()
    nonisolated(unsafe) static var answers: [String: Answer] = [:]
    nonisolated(unsafe) static var requests: [URLRequest] = []

    override static func canInit(with _: URLRequest) -> Bool { true }
    override static func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}

    override func startLoading() {
        guard let url = request.url, let client else { return }
        let answer = Self.lock.withLock {
            Self.requests.append(request)
            return Self.answers[url.absoluteString] ?? .status(404)
        }
        func respond(_ status: Int, _ headers: [String: String] = [:]) -> HTTPURLResponse {
            HTTPURLResponse(url: url, statusCode: status, httpVersion: nil, headerFields: headers)!
        }
        switch answer {
        case .contents(let data):
            client.urlProtocol(self, didReceive: respond(200), cacheStoragePolicy: .notAllowed)
            client.urlProtocol(self, didLoad: data)
        case .redirect(let target):
            let response = respond(302, ["Location": target])
            client.urlProtocol(self, wasRedirectedTo: URLRequest(url: URL(string: target)!), redirectResponse: response)
            client.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        case .status(let status):
            client.urlProtocol(self, didReceive: respond(status), cacheStoragePolicy: .notAllowed)
        case .failure(let code):
            client.urlProtocol(self, didFailWithError: URLError(code))
            return
        }
        client.urlProtocolDidFinishLoading(self)
    }
}

@MainActor
final class SiteIconTests: XCTestCase {
    private let directory = URL.temporaryDirectory.appending(path: UUID().uuidString)
    private var loader: SiteIconLoader!

    override func setUp() async throws {
        loader = SiteIconLoader(directory: directory, protocols: [Websites.self])
        Websites.answers = [:]
        Websites.requests = []
    }

    override func tearDown() async throws {
        try? FileManager.default.removeItem(at: directory)
        UserDefaults.standard.removeObject(forKey: SiteIcons.key)
    }

    private func picture(_ size: Double) -> Data {
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        return UIGraphicsImageRenderer(size: CGSize(width: size, height: size), format: format).pngData {
            UIColor.red.setFill()
            $0.fill(CGRect(x: 0, y: 0, width: size, height: size))
        }
    }

    private var requested: [String] { Websites.requests.compactMap { $0.url?.absoluteString } }

    func testOnlyPublicWebsites() {
        for host in ["example.org", "a.b.example.co.uk", "xn--bcher-kva.example", "Example.ORG"] {
            XCTAssertTrue(SiteIconLoader.isPublic(host), host)
        }
        for host in [
            "", "router", "localhost", "a.localhost", "nas.local", "nas.LAN", "10.0.0.1", "[::1]", "::1", "0x7f.0x1",
            "example.org.", "1.0.0.127.in-addr.arpa",
        ] {
            XCTAssertFalse(SiteIconLoader.isPublic(host), host)
        }
        func host(_ url: String, _ rule: UrlRule = .exactHost, kind: String = "login") -> String? {
            let fields = [Field(name: "url.1", value: .url(url: url, rule: rule))]
            return VaultItem(id: "1", vaultId: "v", kind: kind, title: "x", fields: fields, deletedAt: nil).iconHost
        }
        XCTAssertEqual(host("Example.org/login?token=x"), "example.org")
        XCTAssertEqual(host("https://example.org:8443/a", .domain), "example.org")
        XCTAssertNil(host("https://192.168.0.1"))
        XCTAssertNil(host("example.org", .regex))
        XCTAssertNil(host("example.org", kind: "note"))
    }

    func testLinks() throws {
        let page = """
            <link rel="stylesheet" href="/icon.css"><LINK REL='shortcut icon' HREF='/small.png'>
            <link rel=icon sizes="512x512" href=https://cdn.example.com/large.png?a=1&amp;b=2>
            <link rel="apple-touch-icon" href="touch.png"><link rel="icon" sizes="any" href="/x.svg">
            <link rel="icon" type="image/svg+xml" href="/y"><link rel="icon" href="http://example.org/z.png">
            <link rel="icon" href="https://10.0.0.1/z.png"><link rel="icon" href="data:image/png;base64,AA=="><link rel="icon">
            """
        let url = try XCTUnwrap(URL(string: "https://example.org/start/"))
        XCTAssertEqual(
            SiteIconLoader.links(in: page, of: url).map(\.absoluteString),
            [
                "https://example.org/start/touch.png", "https://cdn.example.com/large.png?a=1&b=2",
                "https://example.org/small.png",
            ])
    }

    func testIconsAreKept() async throws {
        Websites.answers = [
            "https://example.org/": .redirect("https://www.example.org/"),
            "https://www.example.org/": .contents(Data("<link rel=icon href=/a.png>".utf8)),
            "https://www.example.org/a.png": .contents(picture(300)),
        ]
        let image = await loader.icon(for: "example.org")
        XCTAssertEqual(image?.width, 96)
        let count = Websites.requests.count
        for request in Websites.requests {
            XCTAssertEqual(request.value(forHTTPHeaderField: "User-Agent"), "Mozilla/5.0")
            XCTAssertNil(request.value(forHTTPHeaderField: "Cookie"))
        }
        let again = await loader.icon(for: "example.org")
        XCTAssertEqual(again?.width, 96)
        XCTAssertEqual(Websites.requests.count, count, "it is on the device")
        let files = try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
        XCTAssertEqual(files.count, 1)
        XCTAssertFalse(files[0].path().contains("example"))
        try FileManager.default.setAttributes(
            [.modificationDate: Date.now.addingTimeInterval(-31 * 86_400)], ofItemAtPath: files[0].path())
        _ = await loader.icon(for: "example.org")
        XCTAssertGreaterThan(Websites.requests.count, count, "it is old")
    }

    func testWebsitesWithoutUsableIcons() async throws {
        Websites.answers = [
            "https://local.example/": .redirect("https://192.168.0.1/"),
            "https://plain.example/": .redirect("http://plain.example/"),
            "https://large.example/favicon.ico": .contents(Data(count: SiteIconLoader.maxImage + 1)),
            "https://text.example/favicon.ico": .contents(Data("<svg/>".utf8)),
            "https://wide.example/favicon.ico": .contents(picture(2100)),
            "https://gone.example/": .failure(.cannotFindHost),
            "https://offline.example/": .failure(.notConnectedToInternet),
        ]
        for name in ["local", "plain", "large", "text", "wide", "gone", "offline"] {
            let image = await loader.icon(for: "\(name).example")
            XCTAssertNil(image, name)
        }
        XCTAssertFalse(requested.contains { $0.contains("192.168") || $0.hasPrefix("http:") }, "\(requested)")
        let image = await loader.icon(for: "router.local")
        XCTAssertNil(image)

        Websites.answers = [
            "https://gone.example/favicon.ico": .contents(picture(16)),
            "https://offline.example/favicon.ico": .contents(picture(16)),
        ]
        let gone = await loader.icon(for: "gone.example")
        XCTAssertNil(gone, "not asked again for some days")
        let offline = await loader.icon(for: "offline.example")
        XCTAssertNotNil(offline)
    }

    func testNothingIsLoadedWithoutTheUser() async throws {
        Websites.answers = ["https://example.org/favicon.ico": .contents(picture(32))]
        let icons = SiteIcons(loader: loader)
        icons.load("example.org")
        try await Task.sleep(for: .milliseconds(200))
        XCTAssertTrue(Websites.requests.isEmpty)

        UserDefaults.standard.set(true, forKey: SiteIcons.key)
        for host in ["example.org", "example.org", "a.example", "b.example", "c.example", "d.example"] { icons.load(host) }
        for _ in 0..<100 where icons.images.isEmpty { try await Task.sleep(for: .milliseconds(50)) }
        XCTAssertEqual(Array(icons.images.keys), ["example.org"])
        XCTAssertEqual(requested.filter { $0 == "https://example.org/" }.count, 1)
        icons.clear()
        XCTAssertTrue(icons.images.isEmpty)
        icons.load("example.org")
        icons.clear()
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertTrue(icons.images.isEmpty, "the answer came after locking")
        UserDefaults.standard.set(false, forKey: SiteIcons.key)
        icons.removeAll()
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.path()))
    }
}
