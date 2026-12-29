import XCTest

@testable import VaultApp

@MainActor
final class CodeTests: XCTestCase {
    private let settings = "otpauth://totp/Shop:ada?secret=GEZDGNBVGY3TQOJQ"

    private func setup(_ text: String) -> CodeSetup? { URL(string: text).flatMap(CodeSetup.init) }

    func testLinksForOneTimeCodes() throws {
        let shop = try XCTUnwrap(setup(settings))
        XCTAssertEqual([shop.issuer, shop.account], ["Shop", "ada"])
        XCTAssertEqual(setup(settings + "&issuer=Store")?.issuer, "Store")
        let other = try XCTUnwrap(setup("otpauth://totp/Ada?secret=GEZDGNBVGY3TQOJQ"))
        XCTAssertEqual([other.issuer, other.account], ["", "Ada"])
        for text in ["https://example.org", "otpauth://totp/Shop:ada", "otpauth://totp/x?secret=1"] {
            XCTAssertNil(setup(text))
        }

        let user = Field(name: "username", value: .text(text: "ada"))
        let url = Field(name: "url.1", value: .url(url: "https://shop.example", rule: .domain))
        func item(_ title: String, _ fields: [Field]) -> VaultItem {
            VaultItem(id: "1", vaultId: "v", kind: "login", title: title, fields: fields, deletedAt: nil)
        }
        XCTAssertTrue(shop.fits(item("My shop", [])) && shop.fits(item("x", [url])))
        XCTAssertFalse(shop.fits(item("x", [user])))
        XCTAssertTrue(other.fits(item("x", [user])))
    }

    func testCodesForNewDevices() throws {
        let code = PairingCode(server: "https://vault.example.org", code: "ABCD-EFGH")
        XCTAssertEqual(PairingCode(code.text), code)
        XCTAssertNotNil(code.image)
        for text in ["", "https://example.org", "vault-device:ABCD", "vault-device:ABCD@", "vault-device:ABCD@x"] {
            XCTAssertNil(PairingCode(text))
        }
    }

    func testPicturesOfCodes() async throws {
        func picture(_ text: String) throws -> Data {
            let filter = CIFilter(name: "CIQRCodeGenerator", parameters: ["inputMessage": Data(text.utf8)])
            let output = try XCTUnwrap(filter?.outputImage?.transformed(by: .init(scaleX: 10, y: 10)))
            let image = try XCTUnwrap(CIContext().createCGImage(output, from: output.extent))
            return try XCTUnwrap(UIImage(cgImage: image).pngData())
        }
        let found: String
        do {
            found = try await CodeScanner.scan(picture(settings))
        } catch let error where !(error is CodeScanner.Failure) {
            // Vision has no detector for codes in some simulators.
            throw XCTSkip("\(error)")
        }
        XCTAssertEqual(found, settings)
        for data in [try picture("https://example.org"), Data(), nil] {
            do {
                _ = try await CodeScanner.scan(data)
                XCTFail("no code for one-time codes")
            } catch CodeScanner.Failure.noCode {}
        }
        UIPasteboard.general.image = UIImage(data: try picture(settings))
        let copied = try await CodeScanner.scanClipboard()
        XCTAssertEqual(copied, settings)
        UIPasteboard.general.items = []
        do {
            _ = try await CodeScanner.scanClipboard()
            XCTFail("there is no picture")
        } catch {
            XCTAssertEqual(error.userMessage, CodeScanner.Failure.noImage.errorDescription)
        }
        XCTAssertNotEqual(CodeScanner.Failure.noImage.errorDescription, CodeScanner.Failure.noCode.errorDescription)
    }

    func testAddresses() {
        XCTAssertEqual(serverAddress(" vault.example.org "), "https://vault.example.org")
        XCTAssertEqual(serverAddress("http://127.0.0.1:1"), "http://127.0.0.1:1")
        XCTAssertEqual(serverAddress(""), "")
    }

    func testEveryErrorIsExplained() {
        let errors: [(String) -> VaultError] = [
            VaultError.Offline, VaultError.UnexpectedResponse, VaultError.Blocked, VaultError.InvalidHeader, VaultError.InsecureServer, VaultError.WrongPassword, VaultError.WeakPassword,
            VaultError.InvalidKey, VaultError.SignedOut, VaultError.DeviceRemoved, VaultError.IdentityReplaced, VaultError.KeysReplaced, VaultError.KeyServerLogin, VaultError.NoKeyServer,
            VaultError.KeysChanging, VaultError.DeletionUnconfirmed, VaultError.MembersOutdated,
            VaultError.AccountBlocked,
            VaultError.EmailTaken, VaultError.RegistrationClosed, VaultError.TooManyRequests, VaultError.StorageFull, VaultError.NotFound, VaultError.OtherVersion, VaultError.InvalidLink,
            VaultError.OtherServer, VaultError.LoginRequired, VaultError.OtherInvitation, VaultError.MissingLogin, VaultError.UnknownProvider, VaultError.NotPermitted,
            VaultError.OwnsOrganization, VaultError.UnverifiedContact, VaultError.ChangedIdentity, VaultError.Tampered,
            VaultError.UnreadableFile, VaultError.EncryptedFile, VaultError.TooLarge,
        ]
        let messages = errors.map { $0("raw").userMessage }
        XCTAssertEqual(Set(messages).count, errors.count)
        XCTAssertTrue(messages.allSatisfy { $0.hasSuffix(".") && !$0.contains("raw") }, "\(messages)")
        XCTAssertTrue(VaultError.LoginFailed(message: "x").userMessage.hasSuffix(": x"))
        XCTAssertTrue(VaultError.NotReleased(message: "0123-4567").userMessage.hasSuffix("\n0123-4567"))
        XCTAssertEqual(VaultError.Other(message: "x").userMessage, "x")
        XCTAssertEqual(QuickUnlock.Failure(status: errSecParam).userMessage.isEmpty, false)
        XCTAssertTrue(
            QuickUnlock.Failure(status: errSecItemNotFound).userMessage.contains(QuickUnlock.name))
    }
}
