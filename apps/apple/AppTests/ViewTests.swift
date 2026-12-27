import LocalAuthentication
import SwiftUI
import XCTest

@testable import VaultApp

/// Uses the views as a person would.
class ViewTests: ServerTests {
    private var screens: [Screen] = []

    /// The app itself would open an account that a stopped test has left.
    /// XCTest crashes when an asynchronous setup replaces its views.
    override class func setUp() {
        super.setUp()
        MainActor.assumeIsolated { removeApp }
    }

    /// Only once, and not the windows of the system, which may be there already.
    private static let removeApp: Void = {
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        for window in scenes.flatMap(\.windows) where window.windowLevel == .normal {
            window.rootViewController = UIViewController()
        }
    }()

    override func setUp() async throws {
        try await super.setUp()
        UIView.setAnimationsEnabled(false)
    }

    override func tearDown() async throws {
        for screen in screens { screen.close() }
        screens = []
        UIPasteboard.general.items = []
        try await super.tearDown()
    }

    func show(_ view: some View, for model: AppModel) throws -> Screen {
        let screen = try Screen(view.environment(model))
        screens.append(screen)
        return screen
    }

    override var state: String { "\(super.state) \(screens.map(\.contents))" }

    func text(_ key: String.LocalizationValue) -> String { String(localized: key) }

    /// A model for someone else, whose files are elsewhere.
    func openOther(_ session: Session) -> AppModel {
        let model = newModel()
        model.open(session)
        return model
    }

    /// Answers every question of the system for a finger or the passcode.
    func approveEverything() {
        let answer: @convention(block) (AnyObject, Int, NSString, @escaping (Bool, NSError?) -> Void) -> Void = {
            $3(true, nil)
        }
        let selector = #selector(LAContext.evaluatePolicy(_:localizedReason:reply:))
        guard let method = class_getInstanceMethod(LAContext.self, selector) else { return }
        let original = method_setImplementation(method, imp_implementationWithBlock(answer))
        addTeardownBlock { method_setImplementation(method, original) }
    }
}
