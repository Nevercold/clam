import SwiftUI
import XCTest

/// Shows a view in a window and uses it like an assistive technology.
@MainActor
final class Screen {
    private let window: UIWindow
    private weak var opened: UIButton?
    private var openedAt = ContinuousClock.now

    init(_ controller: UIViewController) throws {
        Self.enableAccessibility
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        window = UIWindow(windowScene: try XCTUnwrap(scenes.first))
        window.rootViewController = controller
        window.makeKeyAndVisible()
    }

    convenience init(_ view: some View) throws {
        try self.init(UIHostingController(rootView: view))
    }

    /// Windows in the background show no alerts.
    private func bringToFront() {
        guard !window.isKeyWindow else { return }
        for other in window.windowScene?.windows ?? [] where other !== window && other.isKeyWindow {
            other.isHidden = true
        }
        window.makeKeyAndVisible()
    }

    func close() {
        window.isHidden = true
        window.rootViewController = nil
    }

    /// Views only describe themselves while something asks for it.
    private static let enableAccessibility: Void = {
        let library = dlopen("/usr/lib/libAccessibility.dylib", RTLD_NOW)
        guard let function = dlsym(library, "_AXSSetAutomationEnabled") else { return }
        unsafeBitCast(function, to: (@convention(c) (Int32) -> Void).self)(1)
    }()

    // MARK: Elements

    private var controllers: [UIViewController] {
        Array(sequence(first: window.rootViewController, next: { $0?.presentedViewController }).compactMap(\.self))
    }

    /// Only what is in front can be used.
    private var front: UIView { controllers.last?.view ?? window }

    private func elements(in parent: NSObject) -> [NSObject] {
        // Lists keep cells that they no longer show.
        if let view = parent as? UIView, view.isHidden || view.alpha == 0 { return [] }
        let children = parent.accessibilityElements as? [NSObject] ?? (parent as? UIView)?.subviews ?? []
        return [parent] + children.flatMap(elements)
    }

    private func views(in parent: UIView) -> [UIView] {
        parent.isHidden ? [] : [parent] + parent.subviews.flatMap(views)
    }

    var labels: [String] { elements(in: front).compactMap(\.accessibilityLabel) }

    /// What a failed test needs to know.
    var contents: String {
        let views = views(in: front)
        let fields = views.compactMap { $0 as? UIView & UITextInput }.map { field in
            let range = field.textRange(from: field.beginningOfDocument, to: field.endOfDocument)
            return "\(field.accessibilityLabel ?? "?"): \(range.flatMap(field.text(in:))?.count ?? 0) characters"
        }
        let menus = views.compactMap { $0 as? UIButton }.filter { $0.menu != nil }.map { button in
            "\(button.accessibilityLabel ?? "?"): \(button.menu?.children.map { "\(Swift.type(of: $0)) \($0.title)" } ?? [])"
        }
        let shown = controllers.map { "\(Swift.type(of: $0))".prefix(40) }
        return "\(shown) \(labels), fields \(fields), menus \(menus)"
    }

    private func matches(_ label: String) -> [NSObject] {
        let elements = elements(in: front).filter { $0.accessibilityLabel?.contains(label) == true }
        let exact = elements.filter { $0.accessibilityLabel == label }
        return exact.isEmpty ? elements : exact
    }

    func find(_ label: String) -> NSObject? {
        let elements = matches(label)
        return elements.first { $0.accessibilityTraits.contains(.button) } ?? elements.first
    }

    func wait<T>(for reason: String, line: UInt = #line, until find: () -> T?) async throws -> T {
        bringToFront()
        for attempt in 1...600 {
            if let result = find() { return result }
            try await Task.sleep(for: .milliseconds(50))
            if attempt.isMultiple(of: 20) { scroll() }
        }
        XCTFail("waited too long for \(reason), only found \(contents)", line: line)
        throw CancellationError()
    }

    /// Lists only have the rows that are visible. Starts again at the end.
    private func scroll() {
        for view in views(in: front).compactMap({ $0 as? UIScrollView }) where !(view is UITextView) {
            let top = -view.adjustedContentInset.top
            let end = view.contentSize.height + view.adjustedContentInset.bottom - view.bounds.height
            guard end > top else { continue }
            let next = view.contentOffset.y + view.bounds.height / 2
            view.contentOffset.y = view.contentOffset.y >= end - 1 ? top : min(next, end)
        }
    }

    @discardableResult
    func waitFor(_ label: String, line: UInt = #line) async throws -> NSObject {
        try await wait(for: label, line: line) { find(label) }
    }

    /// The next sheet can only open after the last one has gone.
    func waitUntilClosed(line: UInt = #line) async throws {
        try await wait(for: "the sheet to close", line: line) { controllers.count == 1 ? () : nil }
    }

    func waitUntilGone(_ label: String, line: UInt = #line) async throws {
        try await wait(for: "\(label) to go", line: line) { find(label) == nil ? () : nil }
    }

    // MARK: Actions

    /// Waits until the element can be used.
    func tap(_ label: String, line: UInt = #line) async throws {
        try await wait(for: "\(label) to do something", line: line) { () -> Void? in
            guard let element = find(label), !element.accessibilityTraits.contains(.notEnabled) else { return nil }
            return activate(element) ? () : nil
        }
    }

    private func activate(_ element: NSObject) -> Bool {
        if element.accessibilityActivate() { return true }
        // Buttons in the bar at the bottom don't say how they are used.
        guard let button = element as? UIControl else { return false }
        button.sendActions(for: [.primaryActionTriggered, .touchUpInside])
        return true
    }

    func assertDisabled(_ label: String, line: UInt = #line) async throws {
        try await wait(for: "\(label) to be disabled", line: line) {
            find(label)?.accessibilityTraits.contains(.notEnabled) == true ? () : nil
        }
    }

    /// Replaces the text of a field, found by its label or its position.
    func type(_ text: String, into label: String, line: UInt = #line) async throws {
        let field = try await wait(for: "a field for \(label)", line: line) {
            field(label).flatMap { $0.becomeFirstResponder() ? $0 : nil }
        }
        enter(text, into: field)
        try await Task.sleep(for: .milliseconds(50))
    }

    private func field(_ label: String) -> (UIView & UITextInput)? {
        let fields = views(in: front).compactMap { $0 as? UIView & UITextInput }
        if let field = fields.first(where: { [$0.accessibilityLabel, ($0 as? UITextField)?.placeholder].contains(label) }) {
            return field
        }
        // The label is in the same row.
        guard let row = find(label)?.accessibilityFrame else { return nil }
        return fields.first { field in
            let frame = field.convert(field.bounds, to: nil)
            return frame.minY < row.midY && row.midY < frame.maxY
        }
    }

    private func enter(_ text: String, into field: UIView & UITextInput) {
        field.selectedTextRange = field.textRange(from: field.beginningOfDocument, to: field.endOfDocument)
        field.insertText(text)
    }

    /// Uses the menu of a button or a picker.
    func choose(_ title: String, from label: String, line: UInt = #line) async throws {
        let (button, item) = try await wait(for: "\(title) in the menu \(label)", line: line) {
            () -> (UIButton, UIAction)? in
            guard let row = find(label)?.accessibilityFrame else { return nil }
            // In the same row, or below if the label is long.
            let distance = { (button: UIButton) in abs(button.convert(button.bounds, to: nil).midY - row.midY) }
            let buttons = views(in: front).compactMap { $0 as? UIButton }.filter { button in
                button.menu != nil && button.isEnabled && distance(button) < 100
            }
            let sorted = buttons.sorted { distance($0) < distance($1) }
            return sorted.lazy.compactMap { button in
                self.menu(of: button).flatMap { self.item(title, in: $0) }.map { (button, $0) }
            }.first
        }
        // Opening it may have replaced what is in it.
        try await Task.sleep(for: .milliseconds(100))
        let current = button.menu.flatMap { self.item(title, in: $0) } ?? item
        button.contextMenuInteraction?.dismissMenu()
        opened = nil
        current.performWithSender(nil, target: nil)
        try await Task.sleep(for: .milliseconds(50))
    }

    /// Menus are only made, or brought up to date, when someone opens them.
    private func menu(of button: UIButton) -> UIMenu? {
        // Doing it again closes them.
        if opened !== button || openedAt.duration(to: .now) > .seconds(1) {
            button.performPrimaryAction()
            (opened, openedAt) = (button, .now)
        }
        return button.menu
    }

    private func item(_ title: String, in menu: UIMenu) -> UIAction? {
        for child in menu.children {
            if let action = child as? UIAction, action.title == title, !action.attributes.contains(.disabled) {
                return action
            }
            if let menu = child as? UIMenu, let action = item(title, in: menu) { return action }
        }
        return nil
    }

    /// Chooses files in the window of the system.
    func pick(_ urls: [URL], line: UInt = #line) async throws {
        let picker = try await wait(for: "the files", line: line) {
            (controllers.last as? UIDocumentPickerViewController).flatMap { $0.isBeingPresented ? nil : $0 }
        }
        let delegate = picker.delegate
        await withCheckedContinuation { done in
            picker.dismiss(animated: false) { done.resume() }
        }
        delegate?.documentPicker?(picker, didPickDocumentsAt: urls)
    }

    /// Alerts are not made of views that can be activated.
    func answer(_ title: String, line: UInt = #line) async throws {
        let alert = try await wait(for: "an alert with \(title)", line: line) {
            (controllers.last as? UIAlertController).flatMap { alert in
                alert.isBeingPresented || alert.actions.allSatisfy { $0.title != title } ? nil : alert
            }
        }
        let action = try XCTUnwrap(alert.actions.first { $0.title == title })
        XCTAssertTrue(action.isEnabled, line: line)
        typealias Handler = @convention(block) (UIAlertAction) -> Void
        let handler = action.value(forKey: "handler").map { unsafeBitCast($0 as AnyObject, to: Handler.self) }
        // SwiftUI forgets what the buttons do as soon as the alert has gone.
        handler?(action)
        guard alert.presentingViewController != nil else { return }
        await withCheckedContinuation { done in
            alert.dismiss(animated: false) { done.resume() }
        }
    }
}
