# Termelix

Termelix is a self-hosted SSH workspace. Open terminals in the browser, reconnect to tmux sessions,
transfer files over SFTP, manage tunnels, and monitor host metrics and alerts. One Phoenix application
serves the React UI, HTTP API, and WebSockets.

Termelix began as an Elixir port of [Termix](https://github.com/Termix-SSH/Termix).
The [web client](https://github.com/sysinit-at/termelix-frontend) is maintained separately.
Use the same release tag for both repositories.

## Installation

Download the Docker archive for your Linux host from [the release page](https://github.com/sysinit-at/termelix/releases/tag/v0.5.4)
along with `SHA256SUMS`. Choose `amd64` for Intel and AMD systems or `arm64` for 64-bit ARM.
Set `arch` to match the file you downloaded. The image includes the web client.

```sh
arch=amd64
file="termelix-v0.5.4-linux-$arch.tar.gz"
grep -F "  $file" SHA256SUMS | shasum -a 256 -c - &&
  docker load -i "$file" &&
  docker run -d --name termelix --restart unless-stopped \
    -p 127.0.0.1:8080:8080 \
    -v termelix-data:/app/data termelix:v0.5.4
```

Open [localhost on port 8080](http://localhost:8080) and create the first administrator account.
Keep setup private. For remote access, configure HTTPS at a reverse proxy, set `PHX_HOST` to the public
hostname and restrict `TRUSTED_PROXIES` to the proxy addresses. Set `ALLOWED_ORIGINS` only if additional
trusted browser origins are required.

To build the image from source with Docker Compose, start in an empty working directory.

```sh
git clone --branch v0.5.4 --depth 1 https://github.com/sysinit-at/termelix.git
cd termelix
git clone --branch v0.5.4 --depth 1 https://github.com/sysinit-at/termelix-frontend.git frontend
docker compose -f docker/docker-compose.yml up --build -d
```

## Upgrading and backups

Before upgrading, stop the container and back up the entire data volume. Verify that the archive
contains the SQLite database, any WAL files, and `/app/data/.env`. Protect the backup like a password.
Preserve any secrets supplied through the environment separately. The original `ENCRYPTION_KEY` is
required to decrypt stored credentials. Restart with the same volume and configuration.

Migrations run at startup. Check `/health/live` for liveness and `/health/ready` for database readiness.
For native apps using OIDC, upgrade the client to 0.5.1 or later before upgrading the server.
Older clients that omit the sign-in challenge cannot complete that flow.

## Development

Use Elixir 1.20 with Erlang/OTP 29, Node.js 24 and npm 11 or later. Put the frontend checkout beside
this repository, or set `TERMELIX_FRONTEND_SRC` to the path of a matching checkout.

```sh
mix deps.get --check-locked
mix ecto.create
mix ecto.migrate
./scripts/build-frontend.sh
mix phx.server
```

Open [localhost on port 4000](http://localhost:4000). Run `mix precommit` for the project checks.
Development data lives under `./db/data`. Never commit local databases or generated credentials.

## Command-line client

Download `tmx` and `tmx.sha256` from the [release](https://github.com/sysinit-at/termelix/releases/tag/v0.5.4).
Verify the checksum before running the script. It requires Bash and curl.

```sh
shasum -a 256 -c tmx.sha256
chmod +x tmx
./tmx version
./tmx --help
```

For authenticated commands, set `TERMELIX_URL` to your server URL and supply a scoped API key
through `TERMELIX_TOKEN`. Use a separate key per integration and grant only the hosts and scopes it needs.

## License

The server is distributed under the [MIT license](LICENSE). The [frontend fork](https://github.com/sysinit-at/termelix-frontend/blob/main/LICENSE)
is separately licensed under Apache 2.0.
