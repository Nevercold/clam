import SwiftUI
import XCTest

@testable import VaultApp

final class QuickUnlockTests: ViewTests {
    override func setUp() async throws {
        try await super.setUp()
        try await FaceID.prepare()
        QuickUnlock.disable()
        addTeardownBlock { @MainActor in
            QuickUnlock.disable()
            QuickUnlock.days = QuickUnlock.defaultDays
            FaceID.enroll(false)
        }
    }

    /// Not in the test itself, which could keep the session.
    private func rememberPassword(in model: AppModel) throws {
        QuickUnlock.passwordWasUsed(in: try XCTUnwrap(model.session))
    }

    private func enable(for model: AppModel) throws {
        let session = try XCTUnwrap(model.session)
        QuickUnlock.passwordWasUsed(in: session)
        XCTAssertFalse(QuickUnlock.isAvailable(), "nobody has turned it on")
        try QuickUnlock.enable(in: session)
        XCTAssertTrue(QuickUnlock.isAvailable())
    }

    func testThePasswordIsNeededAgain() async throws {
        let model = try openModel()
        try enable(for: model)
        XCTAssertEqual(QuickUnlock.days, 14)
        QuickUnlock.days = 3
        let date = Storage.defaults.object(forKey: "passwordDate")
        let boot = Storage.defaults.object(forKey: "passwordBoot")

        let invalid: [(String, Any, String)] = [
            ("passwordDate", Date.now.addingTimeInterval(-3 * 86_400 - 1), "too long ago"),
            ("passwordDate", Date.now.addingTimeInterval(3600), "the clock was changed"),
            ("passwordBoot", 0.0, "the device was restarted"),
        ]
        for (key, value, reason) in invalid {
            Storage.defaults.set(value, forKey: key)
            XCTAssertFalse(QuickUnlock.isAvailable(), reason)
            Storage.defaults.set(date, forKey: "passwordDate")
            Storage.defaults.set(boot, forKey: "passwordBoot")
            XCTAssertFalse(QuickUnlock.isAvailable(), "the key is gone for good")
            QuickUnlock.passwordWasUsed(in: try XCTUnwrap(model.session))
            XCTAssertTrue(QuickUnlock.isAvailable())
        }
        QuickUnlock.days = 400
        XCTAssertEqual(QuickUnlock.days, 14)
    }

    func testKeysThatAreOutdated() async throws {
        let model = try openModel()
        try enable(for: model)
        try QuickUnlock.save(Data(repeating: 7, count: 32))
        let directory = model.directory
        model.lock()
        XCTAssertThrowsError(
            try QuickUnlock.withKey { try Session.unlockQuick(directory: directory, key: $0) }
        ) { XCTAssertTrue($0 is QuickUnlock.Failure) }
        XCTAssertFalse(QuickUnlock.isAvailable())
        XCTAssertThrowsError(try QuickUnlock.withKey { $0 })
    }

    func testUnlocking() async throws {
        let model = try openModel()
        try rememberPassword(in: model)
        let settings = try show(SettingsView(path: [.security]), for: model)
        let label = text("Unlock with \(QuickUnlock.name)")
        try await settings.tap(label)
        try await answer { QuickUnlock.isEnabled }
        settings.close()

        model.lock(byUser: true)
        let screen = try show(RootView().environment(\.scenePhase, .active), for: model)
        try await screen.tap(text("Use \(QuickUnlock.name)"))
        try await answer { model.isUnlocked }

        let again = try show(SettingsView(path: [.security]), for: model)
        try await again.tap(label)
        try await wait("it to be off") { !QuickUnlock.isEnabled }
        XCTAssertFalse(QuickUnlock.isAvailable())
    }

    /// Shows the right face until the app has noticed it.
    private func answer(line: UInt = #line, until isDone: () -> Bool) async throws {
        for _ in 0..<60 where !isDone() {
            FaceID.show(matching: true)
            try await Task.sleep(for: .milliseconds(500))
        }
        XCTAssertTrue(isDone(), state, line: line)
    }
}
