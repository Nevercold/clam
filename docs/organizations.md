# Single sign-on for organizations

This guide is for people who run a server for an organization. How it works is in the [design](design.md#single-sign-on) and the [specification](../spec/organizations.md).

## Identity provider

1. Create a public OpenID Connect client with PKCE (S256) at your provider. The only redirect address is `digital.wltr.vault:/login`. The app needs the scopes `openid`, `email` and `profile`.
2. Allow the provider on the server, with the exact issuer: `VAULT_SSO_ISSUERS=https://login.example.org`.
3. An owner enters the issuer and the client ID in the app, in the settings of the organization.

The app can also create a token for SCIM there. With it, your provider can end the access of people who leave.

## Key server

Usually people set up new devices with their Secret Key, or with another device. With a key server, the login at your provider is enough, also after someone has lost everything. In return, you can open these accounts. Everyone who controls the key server or the identity provider can do the same, so protect both accordingly.

Another app on the device of a user could start the same login and receive the answer, because any app can use the redirect address. It would then get the keys of the account. The key server therefore only accepts logins where people have just entered their password, so that they notice one they did not start. The provider has to support `prompt=login` and `max_age` for this, and to send `auth_time` in its tokens. If it does not, `--allow-old-logins` turns this off, and the key server logs a warning when it starts. Then let your provider ask for consent or a second factor at every login to this client. With managed devices, only allow apps you trust.

Run it on another host than the server, behind a reverse proxy with TLS. It is part of the Docker image of the server, as `vault-key-server`.

```
export VAULT_KEYS_DATA=/var/lib/vault-keys
export VAULT_KEYS_KEY_FILE=/etc/vault-keys/key
vault-key-server new-key
vault-key-server serve --issuer https://login.example.org --client-id vault --behind-proxy
```

It takes at most 60 requests per minute from each client. `--behind-proxy` makes it read the client address from `X-Forwarded-For`, so only use it if nobody can reach the key server without the proxy. It then believes one proxy on the same machine or in a private network. If there are several in a row, or if it has a public address, name them all with `--trusted-proxies` or `VAULT_KEYS_TRUSTED_PROXIES`, as addresses or networks separated by commas.

Every connection needs an open file. Allow the process at least 20,000 of them, for example with `LimitNOFILE=20000` in a systemd unit or `--ulimit nofile=20000` in Docker. Otherwise a few clients can keep all others out.

The key must not be in the directory of the database, because whoever gets a copy of that would have both. The key server refuses to start then. It also logs a warning if other users of the machine can read the key.

Back up the key and the database, but not in the same place. Without them, people who lose all their devices lose their accounts. After you have restored a backup, the keys of people who have replaced them since are missing. They can go on using their devices, but not set up new ones with the login alone. The next login for the key server from one of their devices puts the keys back, for example when they remove a device.

An owner then enters the address in the app, below the identity provider. New people choose "Set Up with Your Organization" in the app and enter an invitation link. The same link works for their other devices. With `VAULT_REGISTRATION=organizations` on the server, they need no code to create the account.

Accounts that exist already are not affected. When someone leaves, end their account at the provider and delete their keys with `vault-key-server list` and `vault-key-server remove`. If they had logged in within the last 15 minutes, check the list again afterwards. Addresses that the provider has not confirmed are marked as `not verified`, because people could have chosen any.

## Adding members automatically

Without this, an admin invites every person and accepts them. The confirmation service adds everyone who can log in at your provider. It cannot do anything else, but whoever controls it can add members. Run it on another machine than the server.

Set it up once, with an account of its own:

```
export VAULT_DIR=/var/lib/vault-confirm
vault register --server https://vault.example.org --email confirm@example.org
vault confirm join
```

It asks for a link, which is an invitation that an owner has created in the app. The owner then chooses "Accept as Service".

Now start the service. It reads the master password from standard input:

```
vault --stdin confirm run < /etc/vault-confirm/password
```

It prints a link for new members, which you can put on your intranet. The link stays valid until the service is removed from the organization. Only people your provider lets log in to the client can use it, so restrict the client to the right group there.

New members see nothing until an admin shares a vault with them. When someone leaves, end their account at the provider first. Otherwise they could join again.
