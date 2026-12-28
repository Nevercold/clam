# Push relay

Only the publisher of an app can send notifications to it. Servers of other people therefore send them to this relay, which forwards them to Apple. Servers use the relay of the published app by default. If you publish the app under your own account, run your own. The [guide](../docs/push-relay.md) explains when you need one and how to set it up.

```
vault-relay new-key
vault-relay serve --apns-key-file AuthKey.p8 --apns-key-id <key ID> --apns-team-id <team ID>
```

| Variable | Default | Meaning |
| --- | --- | --- |
| `VAULT_RELAY_LISTEN` | `127.0.0.1:8070` | Address and port |
| `VAULT_RELAY_KEY_FILE` | `relay.key` | Key for the handles. With another one, all devices have to register again. |
| `VAULT_RELAY_BEHIND_PROXY` | `false` | Read client addresses from `X-Forwarded-For`. Set it behind a proxy, otherwise all servers and devices share the limit of one client. |
| `VAULT_RELAY_TRUSTED_PROXIES` | none | Like `VAULT_TRUSTED_PROXIES` of the [server](../server/README.md) |
| `VAULT_RELAY_APNS_KEY_FILE` | none | Key for the Apple Push Notification service, from the developer account |
| `VAULT_RELAY_APNS_KEY_ID` | none | ID of this key |
| `VAULT_RELAY_APNS_TEAM_ID` | none | ID of the developer team |
| `VAULT_RELAY_APNS_TOPIC` | `digital.wltr.vault` | Identifier of the app |

It needs a reverse proxy with TLS, and is part of the Docker image of the server. Let the process open at least 20,000 files.

- The app sends the address of the device to `push/register` and gets a handle, which is this address in encrypted form. It gives the handle to its server.
- The server sends handles to `push/send`. The answer lists those that do not work anymore.

The relay stores nothing and there are no accounts. It sees the addresses of servers and devices, and when a server notifies which device. All notifications are the same. A device gets at most 30 in a day.
