# Running a push relay

The relay forwards notifications from Clam servers to iPhones and iPads, for example when someone asks for emergency access.

## Do you need one?

Usually not. Only the publisher of an app can send notifications to it, so all servers send them to the relay of the publisher. For the published app that is `https://vault-push.wltr.digital`, and servers use it without any setting.

| Situation | What to do |
| --- | --- |
| You run a server, and people use the published app | Nothing |
| You do not want notifications to go through this relay | Set `VAULT_PUSH_RELAY` of your server to nothing: `VAULT_PUSH_RELAY: ""`. There are no notifications then. |
| You build the app yourself and sign it with your own developer account | Run your own relay |

Your own relay does not work with the published app. Its address is built into the app, and Apple only accepts notifications for an app from the account it belongs to.

Without a relay, only the notifications are missing. Everything else works, and people see requests when they open the app.

## What the relay learns

It sees the addresses of servers and devices, and when a server notifies which device. It does not see why, because all notifications are the same, and it stores nothing. Your reverse proxy may keep addresses in its log. Servers never get the real address of a device. Devices only contact the relay after someone has turned on notifications in the settings of the app.

## Setting it up

You need:

- a Linux server with Docker, its Compose plugin and a reverse proxy, as in the [guide for the server](install.md). It can be the same machine.
- a domain for the relay. This guide uses `push.example.org`.
- a paid Apple developer account

### 1. Create a key at Apple

In the [developer account](https://developer.apple.com/account/resources/authkeys/list), create a key with Apple Push Notifications service (APNs) turned on. If you are asked for the environment, choose both sandbox and production. Download the file `AuthKey_<key ID>.p8`, which Apple offers only once. Note the key ID, and the team ID from the membership details.

Your app ID also needs the capability Push Notifications.

Whoever has this file can send notifications to everyone who uses your app. Never put it into a repository.

### 2. Add the relay

It is part of the image of the server. Copy the key to the server as `AuthKey.p8`, into the directory with `compose.yaml`. The container runs as user 65532, which has to be able to read it:

```
sudo chown 65532 AuthKey.p8
sudo chmod 400 AuthKey.p8
```

Add this to `services` in `compose.yaml`:

```yaml
  push:
    image: ghcr.io/nevercold/vault-server:0.1.1
    entrypoint: ["vault-relay"]
    command: ["serve"]
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    ulimits:
      nofile: 20000
    # The check in the image is for the server.
    healthcheck:
      disable: true
    # Only for the reverse proxy on this machine.
    ports: ["127.0.0.1:8070:8070"]
    volumes:
      - push:/data
      - ./AuthKey.p8:/run/AuthKey.p8:ro
    environment:
      VAULT_RELAY_LISTEN: 0.0.0.0:8070
      VAULT_RELAY_KEY_FILE: /data/relay.key
      VAULT_RELAY_BEHIND_PROXY: "true"
      VAULT_RELAY_APNS_KEY_FILE: /run/AuthKey.p8
      VAULT_RELAY_APNS_KEY_ID: <key ID>
      VAULT_RELAY_APNS_TEAM_ID: <team ID>
      VAULT_RELAY_APNS_TOPIC: <bundle ID of your app>
```

And the volume at the end of the file:

```yaml
volumes:
  data:
  backups:
  push:
```

### 3. Create the key of the relay

```
docker compose run --rm push new-key
docker compose up -d push
docker compose logs push
```

The log says `listening on 0.0.0.0:8070`. The first command only has to run once. It creates `relay.key`, which encrypts the addresses of the devices that servers get. If it is lost, nobody gets notifications until they have opened the app again, so keep a copy in a safe place:

```
docker compose cp push:/data/relay.key relay.key
```

### 4. Set up the proxy

For Caddy, add this to `/etc/caddy/Caddyfile` and run `sudo systemctl reload caddy`:

```
push.example.org {
    reverse_proxy 127.0.0.1:8070
}
```

If your proxy runs in a container of the same network, use `push:8070` instead. This has to print `ok`:

```
curl https://push.example.org/healthz
```

### 5. Use it

- **App:** set `VAULT_PUSH_RELAY = push.example.org` in `Local.xcconfig`, without `https://`, and build the app again. See the [README of the app](../apps/apple/README.md).
- **Server:** set `VAULT_PUSH_RELAY: https://push.example.org` for every server that your app uses.

Both have to name the same relay, otherwise the app does not offer notifications. Then turn them on in the settings of the app, on a real device.

## If no notification arrives

- The app offers no notifications: the server uses another relay than the app, or its version is too old.
- `docker compose logs vault` says that notifications could not be sent: the server cannot reach the relay.
- `docker compose logs push` shows an error from Apple: the key ID, the team ID or the bundle ID is wrong.
- Each device gets at most 30 notifications in a day.

All settings are in the [README of the relay](../relay/README.md).
