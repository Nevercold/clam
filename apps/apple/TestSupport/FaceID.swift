import LocalAuthentication
import XCTest
import notify

/// The simulator has Face ID, which the menus of the app Simulator control with
/// these notifications.
enum FaceID {
    static func enroll(_ isEnrolled: Bool) {
        let name = "com.apple.BiometricKit.enrollmentChanged"
        var token: Int32 = 0
        guard notify_register_check(name, &token) == NOTIFY_STATUS_OK else { return }
        notify_set_state(token, isEnrolled ? 1 : 0)
        notify_post(name)
        notify_cancel(token)
    }

    static func show(matching: Bool) {
        notify_post("com.apple.BiometricKit_Sim.pearl.\(matching ? "match" : "nomatch")")
    }

    static var isReady: Bool {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }

    /// Skips the test on simulators that do not support this.
    static func prepare() async throws {
        enroll(true)
        for _ in 0..<40 {
            if isReady { return }
            try await Task.sleep(for: .milliseconds(50))
        }
        throw XCTSkip("no Face ID in this simulator")
    }
}
