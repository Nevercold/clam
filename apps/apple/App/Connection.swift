import Network

/// Tells a device without a network from a server that does not answer.
final class Connection: Sendable {
    static let shared = Connection()

    private let monitor = NWPathMonitor()

    private init() {
        monitor.start(queue: .global(qos: .utility))
    }

    var isOnline: Bool { monitor.currentPath.status == .satisfied }
}
