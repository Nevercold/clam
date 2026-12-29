# Installing a server on Linux

This guide sets up a server with Docker and Caddy, from the published image. All settings, and how to restore a backup, are in the [README of the server](../server/README.md).

This is an early draft that nobody has reviewed externally. Do not use it for real passwords.

You need:

- a Linux server, amd64 or arm64, with Docker and its Compose plugin
- a domain that points to the server. This guide uses `vault.example.org`.
- ports 80 and 443 open to the internet. Clients only connect to `https://` addresses.

## 1. Create a key for the backups

Do this on your own machine, not on the server. It needs [age](https://github.com/FiloSottile/age) 1.3 or newer, on a Mac for example from `brew install age`.

```
age-keygen -pq -o backup-key.txt
```

The command prints the public key, which starts with `age1pq1`. The file contains the private key. Without it, nobody can restore a backup, so keep it in a safe place and never copy it to the server.

## 2. Start the server

On the server, create a directory with the public key in `.env`:

```
mkdir vault && cd vault
echo 'VAULT_BACKUP_RECIPIENT=age1pq1…' > .env
chmod 600 .env
```

Save this as `compose.yaml` in the same directory:

```yaml
services:
  vault:
    image: ghcr.io/nevercold/vault-server:0.1.1
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    # Each connection needs one.
    ulimits:
      nofile: 20000
    # Only for the reverse proxy on this machine.
    ports: ["127.0.0.1:8080:8080"]
    volumes:
      - data:/data
      # Copy these to another machine.
      - backups:/backups
    environment:
      VAULT_REGISTRATION: invite
      VAULT_BEHIND_PROXY: "true"
      VAULT_BACKUP_RECIPIENT: ${VAULT_BACKUP_RECIPIENT:?}

volumes:
  data:
  backups:
```

Then start it:

```
docker compose up -d
docker compose ps
```

After about half a minute, the status is `healthy`. If it is not, `docker compose logs vault` shows why.

## 3. Set up Caddy

[Install Caddy](https://caddyserver.com/docs/install) 2.10 or newer on the server. The packages of many distributions are older, so use the repository of Caddy. Add this to `/etc/caddy/Caddyfile`:

```
vault.example.org {
    reverse_proxy 127.0.0.1:8080
}
```

```
sudo systemctl reload caddy
```

Caddy gets the certificate for TLS on its own. The [README of the server](../server/README.md#running-it) has the settings for nginx.

### Behind another proxy

Some proxies only let requests through that have a certain header, for example the header authentication of NetBird. Clam can send one:

- Take a name of your own, like `X-Access`, and a long random value. `Authorization` does not work, because the server needs it itself. With NetBird, choose the preset for a custom header.
- Enter both in the app under Access Header, when you sign in or in the settings under Account. For the command line client, set `VAULT_ACCESS_HEADER="X-Access: …"` when you sign in, or run `vault access-header` later.
- Each device needs it. If you already use the server, enter it on all of them first, and only then turn on the check in the proxy.

The header only keeps strangers away from the server. It does not protect the vaults, and the devices store it without encryption, because they need it before they are unlocked. Monitoring of `/healthz` through the proxy has to send it too.

## 4. Note the signer

```
docker compose exec vault vault-server signer
```

This prints who signs the backups of this server. Keep it together with `backup-key.txt`. You need both to restore a backup.

## 5. Create an account

```
docker compose exec vault vault-server invite
```

The code works for one registration. In the app, enter `https://vault.example.org` as the server and the code as the invitation code. Run the command again for each further person.

## Notifications

There is nothing to set up. The server sends notifications for iPhones and iPads to the relay of the published app. The [guide for the relay](push-relay.md) explains what it learns, how to turn it off, and when you need your own.

## Backups

The server creates an encrypted backup every day, but only in a volume on the same machine. Copy them to another one regularly. This writes them to the directory `backups`:

```
docker compose cp vault:/backups ./backups
```

Check from time to time that you can [decrypt a backup](../server/README.md#backups).

### To an S3 bucket

Instead of copying them yourself, let a second container upload new backups once an hour, to any storage with an S3 interface. They are already encrypted with your age key. Choose another location than the one of the server, and a bucket that nothing else uses.

Create the bucket on your own machine, with the AWS command line client and in a copy of this repository. The endpoint is an example, your provider has its own:

```
export AWS_ACCESS_KEY_ID=…
export AWS_SECRET_ACCESS_KEY=…
export AWS_DEFAULT_REGION=<location>
export AWS_ENDPOINT_URL=https://<location>.your-objectstorage.com
aws s3api create-bucket --bucket <bucket> --object-lock-enabled-for-bucket
aws s3api put-object-lock-configuration --bucket <bucket> --object-lock-configuration file://server/s3/object-lock.json
aws s3api put-bucket-lifecycle-configuration --bucket <bucket> --lifecycle-configuration file://server/s3/lifecycle.json
```

Nobody can delete a backup in its first 14 days, not even you. After 90 days, the bucket removes it. Wait a few minutes before you continue, because the settings may not apply right away. If your provider supports it, create another access key for the server that can only list, read and write objects.

On the server, download two files into the directory with `compose.yaml`:

```
mkdir -p s3
curl -fo compose.s3.yaml https://raw.githubusercontent.com/Nevercold/clam/main/server/compose.s3.yaml
curl -fo s3/upload.sh https://raw.githubusercontent.com/Nevercold/clam/main/server/s3/upload.sh
chmod 644 s3/upload.sh
```

Add this to `.env`. With `COMPOSE_FILE`, all commands in this guide use both files.

```
COMPOSE_FILE=compose.yaml:compose.s3.yaml
S3_ENDPOINT=https://<location>.your-objectstorage.com
S3_BUCKET=<bucket>
S3_ACCESS_KEY_ID=…
S3_SECRET_ACCESS_KEY=…
```

You can also set `PING_URL`. It is called after each upload, for services that warn you when the calls stop. Then start the container:

```
docker compose up -d
docker compose logs upload
```

If there was no backup yet, it tries again after 5 minutes. Check on your own machine that the files arrive. Each backup has three, which end in `.db.age`, `.db.age.sha256` and `.db.age.sig`:

```
aws s3 ls s3://<bucket>/backups/ --recursive
```

The [README of the server](../server/README.md#to-a-bucket) explains how to get back a version that someone has deleted or overwritten.

## Updates

Copy the latest backup to another machine first. Then change the version of the image in `compose.yaml` and run:

```
docker compose pull
docker compose up -d
```

To check that an image was built from this repository by its own workflow:

```
gh attestation verify oci://ghcr.io/nevercold/vault-server:0.1.1 --repo Nevercold/clam
```
