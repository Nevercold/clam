# Mac, iPhone and iPad app

Requires macOS 26 or iOS 26, an Apple silicon Mac and Xcode 26 or newer.

```
./build-core.sh macosx iphonesimulator iphoneos
open Vault.xcodeproj
```

`build-core.sh` compiles the Rust library and writes it to `Core/`, together with its Swift bindings. Run it again after every change in `core/`. Without arguments it only builds for the Mac. The other platforms need `rustup target add aarch64-apple-ios aarch64-apple-ios-sim`.

Touch ID and AutoFill need entitlements that Apple only grants to developer accounts. `Signing.xcconfig` describes how to sign with yours. Without one, the app works without them on the Mac and in the simulator. An iPhone always needs one.

- `App/` is the app. Views only read the snapshot in `AppModel`.
- `AutoFill/` is the extension that fills in passwords, one-time codes and passkeys. It has no network access and only reads the data of the app. New passkeys are left in an encrypted file, which the app takes over.
- `App/Platform.swift` has the small differences between the platforms. Most views are the same.
- `Shared/` is compiled into both. Calls into the library block, so they go through `inBackground`.

The encrypted data is in the container of the app group, under `Library/Application Support/Vault`. Without a developer account it is in the sandbox container of the app, under `Application Support/Vault`.

On iPhone and iPad, AutoFill only unlocks with Face ID or Touch ID. Extensions get about 120 MB of memory there, and stretching the master password takes 256 MB. We did not want to weaken it for that.

The tests run in the simulator. `AppTests/` checks the model of the app and `AutoFillTests/` the extension, both without a user. `UITests/` uses the app like a person and creates an account and an organization. They need local servers, which the first command runs:

```
cargo run -p vault-client --example app-tests
xcodebuild test -project Vault.xcodeproj -scheme Vault -destination 'platform=iOS Simulator,name=iPhone 17' VAULT_PUSH_RELAY=127.0.0.1:18070
```

They remove the account that is in the simulator. The screenshots are in the result bundle. The faces, notifications and browser in the tests are simulated, and the camera is not used at all. All of them have to be tested on a device. Some simulators cannot read QR codes from pictures either, and that test is then skipped.

Notifications need a [relay](../../relay/README.md). To use your own, your app ID needs the capability Push Notifications, and `Local.xcconfig` the address of your relay. The app only offers notifications if the server uses the same relay.

AutoFill suggests logins above the keyboard. The system decides for which websites, and may offer a login on other hosts of the same domain, even if it is set to This Host. The list in the extension only shows logins at the top that belong to the website.

Not there yet: an icon.
