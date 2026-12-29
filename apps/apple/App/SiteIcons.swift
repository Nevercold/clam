import CryptoKit
import ImageIO
import SwiftUI
import UniformTypeIdentifiers

/// Icons of websites. They are only loaded if the user wants that, because it
/// tells a website and the network that there may be an account.
@MainActor
@Observable
final class SiteIcons {
    nonisolated static let key = "websiteIcons"
    static var isEnabled: Bool { UserDefaults.standard.bool(forKey: key) }

    private(set) var images: [String: CGImage] = [:]
    @ObservationIgnored private var requested: Set<String> = []
    @ObservationIgnored private var waiting: [String] = []
    @ObservationIgnored private var running = 0
    /// Goes up when the images are cleared, so that late answers don't count.
    @ObservationIgnored private var round = 0
    @ObservationIgnored private let loader: SiteIconLoader

    init(loader: SiteIconLoader = SiteIconLoader()) {
        self.loader = loader
    }

    func load(_ host: String) {
        guard Self.isEnabled, requested.insert(host).inserted else { return }
        waiting.append(host)
        startNext()
    }

    /// When the account is locked.
    func clear() {
        round += 1
        images = [:]
        requested = []
        waiting = []
    }

    func removeAll() {
        clear()
        try? FileManager.default.removeItem(at: loader.directory)
    }

    private func startNext() {
        guard running < 4, !waiting.isEmpty else { return }
        let host = waiting.removeFirst()
        running += 1
        let started = round
        Task {
            let image = await loader.icon(for: host)
            running -= 1
            if started == round {
                images[host] = image
            } else if !Self.isEnabled {
                loader.remove(host)
            }
            startNext()
        }
    }
}

struct SiteIconLoader: Sendable {
    static let maxPage = 512 << 10
    static let maxImage = 1 << 20
    private static let size = 96
    private static let day = 86_400.0

    let directory: URL
    private let session: URLSession

    init(
        directory: URL = .cachesDirectory.appending(path: "Website Icons"), protocols: [URLProtocol.Type]? = nil
    ) {
        self.directory = directory
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.urlCredentialStorage = nil
        configuration.urlCache = nil
        configuration.timeoutIntervalForRequest = 10
        configuration.timeoutIntervalForResource = 20
        configuration.allowsConstrainedNetworkAccess = false
        // The usual ones name the app and the languages of the user.
        configuration.httpAdditionalHeaders = ["User-Agent": "Mozilla/5.0", "Accept-Language": "en"]
        if let protocols { configuration.protocolClasses = protocols }
        session = URLSession(configuration: configuration, delegate: Redirects(), delegateQueue: nil)
    }

    /// Only names that are public. Others belong to the network the device is in.
    static func isPublic(_ host: String) -> Bool {
        let labels = host.lowercased().split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count > 1, let last = labels.last, last.first?.isLetter == true else { return false }
        return !["local", "localhost", "internal", "lan", "home", "arpa", "test", "onion"].contains(String(last))
    }

    private static func isAllowed(_ url: URL?) -> Bool {
        guard let url, url.scheme?.lowercased() == "https", url.user() == nil, let host = url.host() else {
            return false
        }
        return isPublic(host)
    }

    private final class Redirects: NSObject, URLSessionTaskDelegate {
        func urlSession(
            _: URLSession, task _: URLSessionTask, willPerformHTTPRedirection _: HTTPURLResponse,
            newRequest request: URLRequest
        ) async -> URLRequest? {
            isAllowed(request.url) ? request : nil
        }
    }

    // MARK: Files

    private func file(for host: String) -> URL {
        let name = SHA256.hash(data: Data(host.utf8)).map { String(format: "%02x", $0) }.joined()
        return directory.appending(path: name)
    }

    func remove(_ host: String) {
        try? FileManager.default.removeItem(at: file(for: host))
    }

    /// An empty file means that the website has no icon.
    private func stored(_ host: String) -> Data? {
        let file = file(for: host)
        guard let contents = try? Data(contentsOf: file),
            let date = try? file.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate
        else { return nil }
        let age = Date.now.timeIntervalSince(date)
        return (0...(contents.isEmpty ? 7 : 30) * Self.day).contains(age) ? contents : nil
    }

    private func store(_ contents: Data, for host: String) {
        try? FileManager.default.createDirectory(
            at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        #if os(iOS)
            try? contents.write(to: file(for: host), options: [.atomic, .completeFileProtection])
        #else
            try? contents.write(to: file(for: host), options: .atomic)
        #endif
    }

    // MARK: Loading

    func icon(for host: String) async -> CGImage? {
        guard Self.isPublic(host) else { return nil }
        if let contents = stored(host) { return Self.image(contents) }
        do {
            let image = try await download(host)
            store(image.flatMap(Self.png) ?? Data(), for: host)
            return image
        } catch let error as URLError where [.cannotFindHost, .secureConnectionFailed].contains(error.code) {
            store(Data(), for: host)
        } catch {
            // Maybe only the connection is bad.
        }
        return nil
    }

    private func download(_ host: String) async throws -> CGImage? {
        guard let start = URL(string: "https://\(host)/") else { return nil }
        var addresses: [URL] = []
        if let (page, url) = try await get(start, limit: Self.maxPage, whole: false) {
            addresses = Self.links(in: String(decoding: page, as: UTF8.self), of: url)
        }
        for address in addresses.prefix(3) + [start.appending(path: "favicon.ico")] {
            if let (contents, _) = try? await get(address, limit: Self.maxImage, whole: true),
                let image = Self.image(contents)
            {
                return image
            }
        }
        return nil
    }

    /// Stops at the limit. A page is still useful then, an image is not.
    private func get(_ url: URL, limit: Int, whole: Bool) async throws -> (Data, URL)? {
        guard Self.isAllowed(url) else { return nil }
        let (bytes, response) = try await session.bytes(from: url)
        guard (response as? HTTPURLResponse)?.statusCode == 200 else {
            bytes.task.cancel()
            return nil
        }
        var contents = Data()
        for try await byte in bytes {
            if contents.count == limit {
                bytes.task.cancel()
                if whole { return nil }
                break
            }
            contents.append(byte)
        }
        return (contents, response.url ?? url)
    }

    /// Addresses of the icons of a page, the most suitable ones first.
    static func links(in page: String, of url: URL) -> [URL] {
        let found = page.matches(of: /<link\b[^>]*>/.ignoresCase()).compactMap { match -> (url: URL, size: Int)? in
            let tag = String(match.output)
            func value(_ name: String) -> String? {
                guard let pattern = try? Regex("\\s\(name)\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s>]+))").ignoresCase(),
                    let output = tag.firstMatch(of: pattern)?.output
                else { return nil }
                return (1...3).lazy.compactMap { output[$0].substring }.first.map {
                    $0.replacing("&amp;", with: "&").trimmingCharacters(in: .whitespaces)
                }
            }
            let kinds = (value("rel") ?? "").lowercased().split(separator: " ")
            guard let kind = kinds.first(where: { $0 == "icon" || $0.hasPrefix("apple-touch-icon") }),
                let href = value("href"), let address = URL(string: href, relativeTo: url)?.absoluteURL,
                isAllowed(address), value("type")?.contains("svg") != true, address.pathExtension != "svg"
            else { return nil }
            let size = value("sizes").flatMap { $0.prefix { $0.isNumber }.isEmpty ? nil : Int($0.prefix { $0.isNumber }) }
            return (address, size ?? (kind == "icon" ? 32 : 180))
        }
        // The smallest that is large enough, otherwise the largest.
        let large = found.filter { $0.size >= size }.sorted { $0.size < $1.size }
        let small = found.filter { $0.size < size }.sorted { $0.size > $1.size }
        return (large + small).map(\.url)
    }

    // MARK: Images

    /// Only simple formats, scaled down.
    static func image(_ contents: Data) -> CGImage? {
        let formats: [UTType] = [.png, .ico, .jpeg, .gif, .webP]
        guard let source = CGImageSourceCreateWithData(contents as CFData, nil),
            let type = CGImageSourceGetType(source), formats.contains(where: { $0.identifier == type as String })
        else { return nil }
        // Files of the type ICO have several sizes.
        let sizes = (0..<min(CGImageSourceGetCount(source), 16)).map { index -> (index: Int, width: Int) in
            let properties = CGImageSourceCopyPropertiesAtIndex(source, index, nil) as? [CFString: Any]
            let width = properties?[kCGImagePropertyPixelWidth] as? Int ?? 0
            let height = properties?[kCGImagePropertyPixelHeight] as? Int ?? 0
            return (index, max(width, height) <= 2048 ? min(width, height) : 0)
        }
        guard let largest = sizes.max(by: { $0.width < $1.width }), largest.width > 0 else { return nil }
        let options: [CFString: Any] = [
            kCGImageSourceCreateThumbnailFromImageAlways: true,
            kCGImageSourceThumbnailMaxPixelSize: size,
            kCGImageSourceShouldCacheImmediately: true,
        ]
        return CGImageSourceCreateThumbnailAtIndex(source, largest.index, options as CFDictionary)
    }

    /// The files never have what the website has sent.
    private static func png(_ image: CGImage) -> Data? {
        let contents = NSMutableData()
        guard
            let destination = CGImageDestinationCreateWithData(contents, UTType.png.identifier as CFString, 1, nil)
        else { return nil }
        CGImageDestinationAddImage(destination, image, nil)
        return CGImageDestinationFinalize(destination) ? contents as Data : nil
    }
}

extension VaultItem {
    /// The website whose icon stands for this item.
    var iconHost: String? {
        guard itemKind == .login else { return nil }
        return fields.lazy.compactMap { field -> String? in
            guard case .url(let text, let rule) = field.value, rule != .regex else { return nil }
            let url = URL(string: text.contains("://") ? text : "https://\(text)")
            guard let host = url?.host()?.lowercased(), SiteIconLoader.isPublic(host) else { return nil }
            return host
        }.first
    }
}
