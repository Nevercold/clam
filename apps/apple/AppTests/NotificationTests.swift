import SwiftUI
import UserNotifications
import XCTest

@testable import VaultApp

/// Needs a relay, see README.md. Only the answers of iOS are not real.
final class NotificationTests: ViewTests {
    private func replace(_ type: AnyClass, _ selector: Selector, with block: Any) throws {
        let method = try XCTUnwrap(class_getInstanceMethod(type, selector))
        let original = method_setImplementation(method, imp_implementationWithBlock(block))
        addTeardownBlock { method_setImplementation(method, original) }
    }

    private func allow(_ isAllowed: Bool) throws {
        let answer: @convention(block) (AnyObject, UInt, @escaping @Sendable (Bool, NSError?) -> Void) -> Void = {
            $2(isAllowed, nil)
        }
        let selector = #selector(UNUserNotificationCenter.requestAuthorization(options:completionHandler:))
        try replace(UNUserNotificationCenter.self, selector, with: answer)
    }

    private func register(_ token: Data?) throws {
        let answer: @convention(block) (UIApplication) -> Void = { app in
            MainActor.assumeIsolated {
                if let token {
                    app.delegate?.application?(app, didRegisterForRemoteNotificationsWithDeviceToken: token)
                } else {
                    app.delegate?.application?(
                        app, didFailToRegisterForRemoteNotificationsWithError: URLError(.unknown))
                }
            }
        }
        let selector = NSSelectorFromString("registerForRemoteNotifications")
        try replace(UIApplication.self, selector, with: answer)
    }

    func testTurningThemOnAndOff() async throws {
        let model = try openModel()
        let session = try XCTUnwrap(model.session)
        let relay = try XCTUnwrap(Notifications.relay)
        guard try session.offersNotifications(relay: relay) else { throw XCTSkip("the server uses no relay") }
        let screen = try show(SettingsView(path: [.security]), for: model)
        let label = text("Notifications")

        try allow(false)
        try await screen.tap(label)
        try await screen.waitFor(Notifications.Failure.notAllowed.localizedDescription)
        XCTAssertFalse(Notifications.isEnabled)

        try allow(true)
        try register(nil)
        try await screen.tap(label)
        try await screen.waitFor(Notifications.Failure.notRegistered.localizedDescription)
        XCTAssertFalse(Notifications.isEnabled)

        try register(Data(repeating: 7, count: 32))
        try await screen.tap(label)
        try await wait("the notifications") { Notifications.isEnabled }
        Notifications.refresh(in: model)
        try await screen.tap(label)
        try await wait("the end of the notifications") { !Notifications.isEnabled }

        try await screen.tap(label)
        try await wait("the notifications") { Notifications.isEnabled }
        Notifications.forget()
        XCTAssertFalse(Notifications.isEnabled)
    }
}
