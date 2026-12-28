// Writes the licenses of all Rust packages in the app to App/Acknowledgements.json.
//
// usage: swift scripts/acknowledgements.swift
import Foundation

struct Metadata: Decodable {
    struct Package: Decodable {
        struct Target: Decodable { let kind: [String] }
        let id: String
        let name: String
        let version: String
        let license: String?
        let repository: String?
        let source: String?
        let authors: [String]
        let manifest_path: String
        let targets: [Target]
    }
    struct Resolve: Decodable {
        struct Node: Decodable {
            struct Dependency: Decodable {
                struct Kind: Decodable { let kind: String? }
                let pkg: String
                let dep_kinds: [Kind]
            }
            let id: String
            let deps: [Dependency]
        }
        let nodes: [Node]
    }
    let packages: [Package]
    let resolve: Resolve
}

struct Acknowledgement: Encodable {
    let name: String
    let version: String
    let license: String
    let url: String?
    /// Position in `texts`
    let texts: [Int]
}

struct Output: Encodable {
    var packages: [Acknowledgement] = []
    var texts: [String] = []
}

/// For packages that name the license without including it.
let mit = """
    Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
    """

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(1)
}

let apple = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent()

let cargo = Process()
cargo.executableURL = URL(filePath: "/usr/bin/env")
cargo.arguments = [
    "cargo", "metadata", "--format-version", "1", "--locked",
    "--filter-platform", "aarch64-apple-darwin", "--filter-platform", "aarch64-apple-ios",
]
cargo.currentDirectoryURL = apple.deletingLastPathComponent().deletingLastPathComponent()
let pipe = Pipe()
cargo.standardOutput = pipe
try cargo.run()
let json = pipe.fileHandleForReading.readDataToEndOfFile()
cargo.waitUntilExit()
guard cargo.terminationStatus == 0 else { fail("cargo metadata failed") }

let metadata = try JSONDecoder().decode(Metadata.self, from: json)
let packages = Dictionary(uniqueKeysWithValues: metadata.packages.map { ($0.id, $0) })
let nodes = Dictionary(uniqueKeysWithValues: metadata.resolve.nodes.map { ($0.id, $0) })

// Macros and build scripts only run while the app is built.
var used: Set<String> = []
var open = metadata.packages.filter { $0.name == "vault-ffi" }.map(\.id)
while let id = open.popLast() {
    guard let package = packages[id], !package.targets.contains(where: { $0.kind.contains("proc-macro") }),
        used.insert(id).inserted
    else { continue }
    for dependency in nodes[id]?.deps ?? [] where dependency.dep_kinds.contains(where: { $0.kind == nil }) {
        open.append(dependency.pkg)
    }
}

func licenseFiles(of package: Metadata.Package) throws -> [String] {
    let directory = URL(filePath: package.manifest_path).deletingLastPathComponent()
    let names = try FileManager.default.contentsOfDirectory(atPath: directory.path)
        .filter { name in
            let name = name.uppercased()
            return ["LICENSE", "LICENCE", "COPYING", "NOTICE", "UNLICENSE", "COPYRIGHT"].contains { name.hasPrefix($0) }
                && !name.hasSuffix(".RS")
        }
        .sorted()
    // With a choice of licenses, the shortest one is enough.
    let mit = names.filter { $0.uppercased().contains("MIT") }
    let hasChoice = (package.license ?? "").contains("OR") || (package.license ?? "").contains("/")
    return try (hasChoice && !mit.isEmpty ? mit : names).compactMap { name in
        let url = directory.appending(path: name)
        var isDirectory: ObjCBool = false
        FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory)
        return isDirectory.boolValue ? nil : try String(contentsOf: url, encoding: .utf8)
    }
}

var output = Output()
let external = used.compactMap { packages[$0] }.filter { $0.source != nil }
for package in external.sorted(by: { ($0.name, $0.version) < ($1.name, $1.version) }) {
    guard let license = package.license else { fail("\(package.name) has no license") }
    var texts = try licenseFiles(of: package).map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
    if texts.isEmpty {
        print("no license file: \(package.name) \(package.version), \(license)")
        let authors = package.authors.isEmpty ? "the authors of \(package.name)" : package.authors.joined(separator: ", ")
        let terms = license.contains("MIT") ? mit : "https://spdx.org/licenses/\(license).html"
        texts = ["Copyright (c) \(authors)\n\n\(terms)"]
    }
    let positions = texts.map { text in
        if let position = output.texts.firstIndex(of: text) { return position }
        output.texts.append(text)
        return output.texts.count - 1
    }
    output.packages.append(
        Acknowledgement(
            name: package.name, version: package.version, license: license, url: package.repository, texts: positions))
}

let encoder = JSONEncoder()
encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
var data = try encoder.encode(output)
data.append(contentsOf: Data("\n".utf8))
try data.write(to: apple.appending(path: "App/Acknowledgements.json"))
print("\(output.packages.count) packages, \(output.texts.count) texts, \(data.count / 1024) KiB")
