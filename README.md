# Clam

A self-hosted password manager with end-to-end encryption. The packages, the server and the command line client are called `vault`.

This is an early draft. There is a design, a specification of the formats, a server, a command line client and an early app for Mac, iPhone and iPad. Nothing has been reviewed externally. Do not use it for real passwords.

- [Design](docs/design.md)
- [Specification](spec/README.md)
- [Installing a server on Linux](docs/install.md)
- [Running a server](server/README.md)
- [Running a push relay](docs/push-relay.md), only needed for your own build of the app
- [Single sign-on for organizations](docs/organizations.md)
- [Mac, iPhone and iPad app](apps/apple/README.md)
- [Reporting a vulnerability](SECURITY.md)

## Layout

| Directory | Contents | License |
| --- | --- | --- |
| `spec/` | Protocol and formats, test vectors | CC BY 4.0 |
| `core/` | Rust libraries shared by clients and server | GPL-3.0 |
| `cli/` | Command line client | GPL-3.0 |
| `server/` | Server | AGPL-3.0 |
| `key-server/` | Keeps the keys of accounts that belong to an organization | AGPL-3.0 |
| `relay/` | Forwards notifications from servers to Apple | AGPL-3.0 |
| `apps/` | Client apps and browser extension | GPL-3.0 |

## Development

Rust 1.89 or newer is required.

```
cargo test
cargo clippy --all-targets -- -D warnings
```

Format changes start in `spec/`. The core, the server and the test vectors change in the same commit.
