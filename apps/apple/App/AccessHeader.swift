import SwiftUI

/// What the user has entered for a proxy in front of the server.
struct HeaderInput {
    var name = ""
    var value = ""

    init(_ header: AccessHeader? = nil) {
        (name, value) = (header?.name ?? "", header?.value ?? "")
    }

    var header: AccessHeader? {
        let (name, value) = (name.trimmingCharacters(in: .whitespaces), value.trimmingCharacters(in: .whitespaces))
        return name.isEmpty && value.isEmpty ? nil : AccessHeader(name: name, value: value)
    }
}

private struct HeaderFields: View {
    @Binding var input: HeaderInput

    var body: some View {
        TextField("Header Name", text: $input.name, prompt: Text(verbatim: "X-Access"))
            .literalInput(.key)
            .fieldLabel("Header Name")
        SecureField("Header Value", text: $input.value)
            .withoutAutoFill()
            .fieldLabel("Header Value")
    }
}

private struct HeaderHint: View {
    var body: some View {
        Text("Only needed if a proxy in front of your server asks for it. Clam sends it with each request to this server.")
            .foregroundStyle(.secondary)
    }
}

/// Closed until someone needs it, because most people don't.
struct AccessHeaderSection: View {
    @Binding var input: HeaderInput
    @State private var isOpen = false

    var body: some View {
        Section {
            DisclosureGroup("Access Header", isExpanded: $isOpen) { HeaderFields(input: $input) }
        } footer: {
            if isOpen { HeaderHint() }
        }
    }
}

/// For an account that is set up already.
struct AccessHeaderForm: View {
    @Environment(AppModel.self) private var model
    @State private var input = HeaderInput()

    var body: some View {
        ActionForm(title: "Access Header", action: "Save") {
            let header = input.header
            try await model.perform { try $0.setAccessHeader(header: header) }
            model.sync()
        } content: {
            Section {
                HeaderFields(input: $input)
            } footer: {
                HeaderHint()
            }
        }
        .onAppear { input = HeaderInput(model.session?.accessHeader()) }
    }
}
