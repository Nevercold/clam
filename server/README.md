# Server

Stores encrypted vaults in a SQLite database. It needs a reverse proxy that handles TLS, because clients only connect to `https://` addresses.

## Running it

```
age-keygen -pq -o backup-key.txt        # on your own machine, age 1.3 or newer
export VAULT_BACKUP_RECIPIENT=age1pq1…  # the public key it prints
docker compose -f server/compose.yaml up -d
docker compose -f server/compose.yaml exec vault vault-server signer
docker compose -f server/compose.yaml exec vault vault-server invite
```

`signer` prints who signs the backups of this server. Keep it together with `backup-key.txt`. The last command prints a code for one registration.

The compose file builds the image from this repository. Releases are also published as `ghcr.io/nevercold/vault-server` for amd64 and arm64. To check that such an image was built from this repository by its own workflow:

```
gh attestation verify oci://ghcr.io/nevercold/vault-server:<version> --repo Nevercold/vault
```

Without Docker, run `cargo run --release --package vault-server -- serve`.

| Variable | Default | Meaning |
| --- | --- | --- |
| `VAULT_LISTEN` | `127.0.0.1:8080` | Address and port |
| `VAULT_DATA` | `data` | Directory of the database |
| `VAULT_REGISTRATION` | `invite` | `open`, `invite`, `organizations` or `closed`. With `organizations`, an invitation of an organization that has an identity provider also works. Such an invitation works for one account, or for any number if a confirmation service has created it. Every account can create an organization, so everyone with an account can let any number of others in. Only use this mode if you trust everyone who gets an account. |
| `VAULT_BEHIND_PROXY` | `false` | Read client addresses from `X-Forwarded-For` |
| `VAULT_TRUSTED_PROXIES` | none | Addresses or networks of the proxies, such as `10.0.0.0/8`, separated by commas. Needed if there are several in a row, or if they are not in a private network. |
| `VAULT_STORAGE_LIMIT` | `2048` | MiB each account can store, `0` for no limit. Signed states and keys have a limit of their own, which is always 128 MiB. |
| `VAULT_SSO_ISSUERS` | none | Addresses of identity providers that organizations may use, separated by commas |
| `VAULT_PUSH_RELAY` | `https://vault-push.wltr.digital` | Address of the relay for notifications on iPhones and iPads. The default is the one of the published app, which accepts no other. It sees the address of your server, and when it notifies which device, but only for people who have turned notifications on. Set it to nothing to turn them off for everyone. |
| `VAULT_BACKUP_RECIPIENT` | none | Public age key. There are no backups without it. |
| `VAULT_BACKUP_DIR` | `backups` | Directory for backups |

The Docker image sets its own paths and listens on all interfaces of the container.

With `VAULT_BEHIND_PROXY`, the server believes one proxy on the same machine or in a private network, and takes the last address in the header. With `VAULT_TRUSTED_PROXIES`, it believes only those, and takes the last address that is not one of them. Anyone else who can reach the server from a trusted network can choose their own address and avoid the rate limits, so do not let them. If other machines or containers are in the same private network, name the proxy with `VAULT_TRUSTED_PROXIES`. The proxy has to add the address of the client to the header:

```
# Caddy does it without a setting.
vault.example.org {
    reverse_proxy 127.0.0.1:8080
}

# nginx, inside of the server block
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_http_version 1.1;
    client_max_body_size 32m;
    proxy_read_timeout 60s;
}
```

Without the header, everyone counts as one client, and the server logs a warning once an hour. The proxy should limit the connections of each client, because the server only sees their requests. Without Docker, let the process open at least 20,000 files.

Clients offer the hybrid key exchange `X25519MLKEM768` first. Use a proxy that supports it, such as Caddy 2.10 or nginx with OpenSSL 3.5. Vaults are end-to-end encrypted either way, but email addresses and other metadata are only protected by TLS.

## Updating

The apps tell their users when the server is out of date. Make sure that you have a current [backup](#backups), because an older server cannot open a database that a newer one has changed. With the published image, change its version in your compose file and run:

```
docker compose pull
docker compose up -d
```

If you build the image from this repository:

```
git pull
docker compose -f server/compose.yaml up -d --build
```

## Backups

The server creates a backup when it starts and then every 24 hours. It keeps 7 daily, 4 weekly and 12 monthly ones, and reads all of them back once a day to find damaged files. Those stay where they are and do not count, like files with a time in the future and those that this server has not signed since the last restore. The log names them every day until you move them away. So after a restore, move the older backups to another place and keep them there. If the server creates the directory, only its user can open it. If it exists already, its permissions stay as they are, so check them yourself.

The server first makes a copy of the database next to it, encrypts it and deletes the copy again, so the volume of the database needs as much free space as the database has. If a new backup could not be restored, it is only kept as `failed.db.age`, without a signature, until the next one fails. It is there to find out what is wrong, so never restore it. Copy the directory to another machine, or [to a bucket](#to-a-bucket).

Check from time to time that you can decrypt a backup. This needs the private key, so do it on your own machine:

```
vault-server verify --identity backup-key.txt --signer <signer> vault-1767225600.db.age
```

Anyone can encrypt a file for your key, so the signature next to the backup shows that your server has made it, and when. Copy the files `.sha256` and `.sig` as well, and do not rename them. Check that the time in the name is the one you expect, because someone could still give you an older backup. For backups from before there were signatures, replace `--signer <signer>` with `--unsigned`. Then only use files from a place that nobody else can write to. The server refuses files whose database has other tables, triggers or views than its own. It takes the members of vaults and organizations only from what they have signed. It blocks accounts and leaves out vaults and organizations that it cannot verify, and logs which ones. It cannot recognize old data.

To restore, stop the server, move the old database away and run:

```
vault-server restore --identity backup-key.txt --signer <signer> vault-1767225600.db.age
```

The command prints a new signer for the backups from now on. Note it next to the old one, which you still need for the older backups.

If someone had access to the old server, they could also sign backups with its key. Then only use one from before that time. In a bucket with object lock, that is the oldest version of the file, and its upload time is one that nobody can change. Compare it with the time in the name before you restore a backup from a bucket. If they are more than a day apart, find out why.

After that, nobody can sign in until you have released their account. This prevents that an old password works again, or a device that was lost and removed after the backup. For each person:

1. They choose the device on which they last removed another device, changed their password or replaced their keys, or any other if they never did. An older one brings back what they have removed since then, for example a stolen device. The app shows the code of the device when they try to sign in, and always in the settings under Devices.
2. They tell you the code. Check that it is really them as strictly as if you reset a password, in person or in a call that you have started. Whoever has the released device can do everything with the account.
3. Run `vault-server release <email> <code>`. They sign in again, and the device uploads what is newer than the backup. Their other devices only have to sign in after that. If one that was added after the backup, or that you have released by mistake, reports a different history, and only if you have restored a backup, the person has to remove the account from it and set it up again. This also deletes entries that are only on this device, so they first export the items there, save attachments separately, and note entries from vaults whose organization does not allow an export. After the new setup they import what is missing. People who can only read a vault may see a warning about a different history there, until someone who manages the vault and had synced before the restore signs in.

If someone has lost all their devices, run `vault-server release <email>` without a code. The password from the backup works again after that, even if the person has changed it since then. If someone has replaced their identity after the backup, their devices only say that the password is wrong, and no code helps. Everything they have saved since the backup is then only on these devices. They first export the items there, save attachments separately, and only then remove the account. You release them without a code, and they sign in with the password and the Emergency Kit from before the change, import what is missing, and replace all keys again, because the old ones count again. If it turns out that you have released the wrong device, release the right one in the same way. This signs out all devices of the person, and the history of the right one then replaces the other one, unless the wrong device has only added to it. The person should therefore look through the list of devices and remove those they do not know. The person should replace all keys in the settings of their account right after that, because the wrong device may have changed them.

The server also forgets what a backup must not bring back. Contacts have to ask for emergency access again and wait for at least 7 days, organizations need a new token for SCIM, their members log in at the identity provider once more, and all invitations and invite codes are gone. Accounts that were deleted after the backup come back, but nobody can sign in to them. Their contacts get no emergency access either, because nobody is left who could refuse. This applies to everyone whose account you have not released. If a contact needs the access because the owner cannot connect anymore, find out what has happened and run `vault-server release <email>` for the owner. The contact can then ask for it.

People who were removed from an organization after the backup are members again until a device of another member has connected. A former admin could use that to publish changes first, and the server cannot tell who is right. Release the owners of organizations first, and everyone else when their devices have synced. Organizations and their vaults cannot be deleted for 7 days after a restore.

### To a bucket

`compose.s3.yaml` copies new backups to any storage with an S3 interface once an hour. They are already encrypted with your age key. Choose another location than the one of the server, and a bucket that nothing else uses.

Create the bucket with object lock, so that nobody can delete the backups of the last 14 days, not even with the access key. The lifecycle rules remove them after 90 days. If someone deletes or overwrites a backup, the old version stays for 30 more days. `aws s3api list-object-versions` shows it, and `aws s3api get-object --version-id` downloads it. Wait a few minutes before the first upload, because the settings may not apply right away. `aws s3api get-object-retention` shows whether a backup is protected.

```
export AWS_ENDPOINT_URL=https://<location>.your-objectstorage.com
aws s3api create-bucket --bucket <bucket> --object-lock-enabled-for-bucket
aws s3api put-object-lock-configuration --bucket <bucket> --object-lock-configuration file://server/s3/object-lock.json
aws s3api put-bucket-lifecycle-configuration --bucket <bucket> --lifecycle-configuration file://server/s3/lifecycle.json
```

If the provider supports it, create another access key for the server that can only list, read and write objects. Then create `server/.env`, readable only for you:

```
VAULT_BACKUP_RECIPIENT=age1pq1…
S3_ENDPOINT=https://<location>.your-objectstorage.com
S3_BUCKET=<bucket>
S3_ACCESS_KEY_ID=…
S3_SECRET_ACCESS_KEY=…
PING_URL=…
```

`PING_URL` is optional. It is called after each upload, for services that warn you when the calls stop. The container is also marked as unhealthy when there was no upload for two hours, or no new backup for 26 hours.

```
docker compose -f server/compose.yaml -f server/compose.s3.yaml up -d
```
