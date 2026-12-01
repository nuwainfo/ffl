# Self-host a `sish` tunnel for FastFileLink (ffl)

While ffl supports Cloudflare and Ngrok, sish is the perfect open-source companion for those who want a simple, SSH-based tunnel server they can host themselves.

This guide shows how to self-host **[`sish`](https://docs.ssi.sh/)** and connect it to **FastFileLink** as a custom tunnel provider.

✅ After setup, you (or your users) can simply run:

```bash
ffl --preferred-tunnel my_sish
ffl ./somefile.zip
```

…and `ffl` will generate a share link that uses your **own** `sish` server.

---

## Table of Contents

- [What you’ll build](#what-youll-build)
- [Prerequisites](#prerequisites)
- [Step 1: DNS setup (wildcard)](#step-1-dns-setup-wildcard)
- [Step 2: Deploy sish on a VPS](#step-2-deploy-sish-on-a-vps)
  - [Option A (Recommended): Docker Compose + wildcard TLS](#option-a-recommended-docker-compose--wildcard-tls)
  - [Option B: Single Docker container (bring your own certs)](#option-b-single-docker-container-bring-your-own-certs)
- [Step 3: Verify your sish server](#step-3-verify-your-sish-server)
- [Step 4: Connect `ffl` to sish (add `my_sish`)](#step-4-connect-ffl-to-sish-add-my_sish)
- [Step 5: Share with ffl using your sish tunnel](#step-5-share-with-ffl-using-your-sish-tunnel)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [🏢 Enterprise & Managed Tunnel Solutions](#-enterprise--managed-tunnel-solutions)
---

## What you’ll build

- A `sish` server running on a VPS
- A wildcard domain like `*.tun.example.com`
- HTTPS enabled on `sish` (recommended)
- A custom tunnel entry called `my_sish` in:

```bash
~/.fastfilelink/tunnels.json
```

`ffl` will start a local HTTP server (on a random local port) and will ask `ssh` to publish that port through `sish`.

---

## Prerequisites

### 1) A domain name you control

You’ll configure a wildcard DNS record such as:

- `*.tun.example.com` → your VPS IP address
- (recommended) `tun.example.com` → your VPS IP address

### 2) A VPS with inbound ports open

Open these TCP ports on the VPS firewall / security group:

- `2222/tcp` (SSH entrypoint for tunnels)
- `80/tcp` (HTTP)
- `443/tcp` (HTTPS)

> You can change the SSH port from `2222` if you want—just keep it consistent with the client config.

### 3) SSH client on the machine running `ffl`

- Linux/macOS: already installed
- Windows: use built-in **OpenSSH** (PowerShell: `ssh -V`)

---

## Step 1: DNS setup (wildcard)

Create the following DNS records:

| Type | Name | Value |
|---|---|---|
| A | `tun.example.com` | `<YOUR_VPS_IP>` |
| A | `*.tun.example.com` | `<YOUR_VPS_IP>` |

> **Wildcard is required** for the typical `sish` workflow where each tunnel gets its own subdomain.

Wait for DNS to propagate before continuing.

---

## Step 2: Deploy sish on a VPS

You can deploy `sish` with Docker in two common ways.

### Option A (Recommended): Docker Compose + Let’s Encrypt wildcard TLS (production-ready)

If you want **trusted HTTPS** on `*.tun.example.com`, use the official `sish` Docker Compose deployment with **Let’s Encrypt** wildcard certificates (DNS-01 challenge). This is the production-ready path.

Follow the `sish` “Getting Started” self-host guide and choose their Docker Compose + certificate flow:
- https://docs.ssi.sh/getting-started

When complete, you should have:

- `sish` listening on:
  - `:2222` (ssh)
  - `:80` (http)
  - `:443` (https)
- Valid TLS certs for `*.tun.example.com`
- DNS-01 automation configured with your DNS provider credentials

**Production-ready Compose steps (summarized from sish docs):**

1) **Clone and copy the deploy folder**

```bash
git clone https://github.com/antoniomika/sish.git
cp -R sish/deploy ~/sish
```

2) **Edit `~/sish/le-config.yml`**

Set your email, domain, and DNS provider credentials. The default file uses Cloudflare as an example:

```yaml
acme:
  email_account: AUTH_EMAIL
certificates:
- autorestart:
  - containers:
    - sish
  domains:
  - ssi.sh
  - '*.ssi.sh'
  name: ssi.sh
  profile: cloudflare
profiles:
- name: cloudflare
  provider: cloudflare
  provider_options:
    auth_token: AUTH_TOKEN
```

Replace:

- `AUTH_EMAIL` → your email (used by Let’s Encrypt and some DNS providers)
- `AUTH_TOKEN` → your DNS provider API token/secret
- `ssi.sh` → your domain (e.g. `tun.example.com`)

3) **Edit `~/sish/docker-compose.yml`**

Update the SSH port and domain if you don’t want defaults:

```yaml
    command: |
      --ssh-address=:2222
      --http-address=:80
      --https-address=:443
      --https=true
      --https-certificate-directory=/ssl
      --authentication-keys-directory=/pubkeys
      --private-keys-directory=/keys
      --bind-random-ports=false
      --bind-random-subdomains=false
      --domain=tun.example.com
```

4) **Create symlinks for the certs**

After the `letsencrypt` container issues certs, create symlinks in `deploy/ssl`:

```bash
ln -s /etc/letsencrypt/live/tun.example.com/fullchain.pem ~/sish/ssl/tun.example.com.crt
ln -s /etc/letsencrypt/live/tun.example.com/privkey.pem  ~/sish/ssl/tun.example.com.key
```

> Important: the symlinks must point to `/etc/letsencrypt/...` (absolute paths). The sish container mounts `/etc/letsencrypt`, not `~/sish/letsencrypt`.

5) **Start sish**

```bash
# Prefer Docker Compose v2 if available
docker compose -f ~/sish/docker-compose.yml up -d
# Fallback for distros that only ship docker-compose
docker-compose -f ~/sish/docker-compose.yml up -d
```

6) **Add SSH public keys for users**

`sish` uses SSH public key auth. Put each user’s public key into `~/sish/pubkeys/` (one file per user):

```bash
mkdir -p ~/sish/pubkeys
cp ~/.ssh/id_ed25519.pub ~/sish/pubkeys/you
```

### Option B: Single Docker container (bring your own certs)

If you already have wildcard certificates, you can run `sish` directly. This is also a good fallback if you don’t want Docker Compose.

**1) Create folders on the VPS**

```bash
mkdir -p ~/sish/ssl ~/sish/keys ~/sish/pubkeys
```

**2) Put TLS certificates into `~/sish/ssl/` (for HTTPS)**

You need a wildcard certificate/key pair for `*.tun.example.com`, for example:

- `wildcard.tun.example.com.crt`
- `wildcard.tun.example.com.key`

If you do not have a trusted wildcard cert yet, you can generate a self-signed cert for testing (browser will warn). **This is not production-ready.**

```bash
openssl req -x509 -newkey rsa:2048 -sha256 -days 3650 -nodes \
  -keyout ~/sish/ssl/wildcard.tun.example.com.key \
  -out ~/sish/ssl/wildcard.tun.example.com.crt \
  -subj "/CN=*.tun.example.com" \
  -addext "subjectAltName=DNS:*.tun.example.com,DNS:tun.example.com"
```

**3) Add allowed SSH public keys**

For each user who will create tunnels, copy their `id_ed25519.pub` into:

```bash
~/sish/pubkeys/
```

**4) Run the container**

Replace `tun.example.com` with your domain.

```bash
docker pull antoniomika/sish:latest

docker run -itd --name sish \
  -v ~/sish/ssl:/ssl \
  -v ~/sish/keys:/keys \
  -v ~/sish/pubkeys:/pubkeys \
  --net=host antoniomika/sish:latest \
  --ssh-address=:2222 \
  --http-address=:80 \
  --https-address=:443 \
  --https=true \
  --https-certificate-directory=/ssl \
  --authentication=true \
  --authentication-keys-directory=/pubkeys \
  --private-keys-directory=/keys \
  --bind-random-ports=false \
  --domain=tun.example.com
```

> `--authentication=true` is strongly recommended so your relay doesn’t become a public open proxy.

---

## Step 3: Verify your sish server

Before integrating `ffl`, test manually from the **client machine** (the one that will run `ffl`).

**1) Start a local test web server**

```bash
python3 -m http.server 8080
```

**2) Publish it through sish**

```bash
ssh -p 2222 -R 80:localhost:8080 tun.example.com
```

If everything is correct, `sish` will print an HTTPS URL for the published service.

Now visit the printed HTTPS URL in a browser and verify you see the Python directory listing.
If you used a self-signed cert, your browser will show a warning (this is expected for testing).

✅ If this works, you’re ready to connect `ffl`.

---

## Step 4: Connect `ffl` to sish (add `my_sish`)

`ffl` tunnel settings live at:

```bash
~/.fastfilelink/tunnels.json
```

Add a custom tunnel entry named `my_sish`. This will:

- start `ssh`
- publish `localhost:{port}` (the local HTTP server `ffl` starts)
- parse the printed HTTPS hostname from `sish` output

> Replace `tun.example.com` and `2222` as needed.

<details>
<summary>Click to view a minimal <code>tunnels.json</code> snippet for <code>my_sish (Linux/Mac)</code></summary>

```json
{
  "tunnels": {
    "my_sish": {
      "name": "Self-hosted sish",
      "binary": "ssh",
      "args": [
        "-T",
        "-p", "2222",
        "-o", "ExitOnForwardFailure=yes",
        "-o", "ServerAliveInterval=30",
        "-o", "ServerAliveCountMax=3",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-R", "80:localhost:{port}",
        "tun.example.com"
      ],
      "url_pattern": "https://[^\\s/]+",
      "timeout": 30,
      "enabled": true
    }
  }
}
```

</details>

<details>
<summary>Click to view a minimal <code>tunnels.json</code> snippet for <code>my_sish (Windows)</code></summary>

```json
{
  "tunnels": {
    "my_sish": {
      "name": "Self-hosted sish (Windows-friendly)",
      "binary": "C:\\Windows\\System32\\OpenSSH\\ssh.exe",
      "args": [
        "-T",
        "-p",
        "2222",
        "-o",
        "ExitOnForwardFailure=yes",
        "-o",
        "ServerAliveInterval=30",
        "-o",
        "ServerAliveCountMax=3",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=NUL",
        "-R",
        "80:127.0.0.1:{port}",
        "sish.nuwainfo.com"
      ],
      "url_pattern": "https://[^\\s/]+",
      "timeout": 30,
      "enabled": true
    }
  }
}
```

</details>


### Notes on the configuration

- Do **not** add `-N` for `sish`.  
  `-N` suppresses the server banner, which is where `sish` prints the tunnel URL. Without the URL, `ffl` cannot detect the share link.
- `-R 80:localhost:{port}`  
  Maps the public HTTP service in `sish` to the local `ffl` web server port.
- `url_pattern`  
  `ffl` captures the first `https://...` hostname printed by `sish`. The pattern `https://[^\\s/]+` intentionally stops before `/` to avoid capturing console paths.

---

## Step 5: Share with ffl using your sish tunnel

**1) Set your preferred tunnel once**

```bash
ffl --preferred-tunnel my_sish
```

**2) Share a file or folder**

```bash
ffl ./somefile.zip
# or
ffl ./somefolder/
```

`ffl` will output a share link that uses your own `sish` domain.

---

## Troubleshooting

### “No HTTPS URL found” (ffl can’t parse the URL)

- Verify `ssh -p 2222 -R 80:localhost:8080 tun.example.com` prints an HTTPS URL.
- If you added `-N`, remove it so the URL is printed.
- If your server is HTTP-only, change `url_pattern` to match `http://...` instead, e.g.:

```json
"url_pattern": "http://[^\\s/]+"
```

### “No domain found” / “No TXT record found” (Let’s Encrypt DNS-01 failed)

- For Cloudflare: your token likely **does not have access** to the zone. Create a token with **Zone:Read** + **DNS:Edit** scoped to the zone, then update `le-config.yml` and restart `letsencrypt-dns`.
- Verify the token can see the zone:

```bash
curl -sS -H "Authorization: Bearer <TOKEN>" \
  "https://api.cloudflare.com/client/v4/zones?name=tun.example.com"
```

You should see a non-empty `result` array containing your zone.

### Cloudflare API “400 Bad Request” when querying `/zones?name=...`

- This almost always means the token is **invalid** or **not scoped** to the zone.
- Recreate the token with **Zone:Read** + **DNS:Edit** for `example.com`, then update `le-config.yml` and restart the `letsencrypt-dns` container.

### “Permission denied (publickey)”

- Ensure your public key exists in the server’s authorized keys directory (Compose flow) or `~/sish/pubkeys/` (Option B).
- Verify you’re using the right key on the client (use `ssh -i ~/.ssh/id_ed25519 ...` if needed).

### “Connection refused” / “Timeout”

- Confirm inbound ports are open: `2222`, `80`, `443`
- Confirm DNS points to the correct VPS IP (`tun.example.com` and `*.tun.example.com`)

### “The share link opens, but download fails”

- Make sure your local machine can run the `ffl` HTTP server (no local firewall blocking localhost port).
- Keep the `ffl` process running while the recipient downloads.

---

## Security notes

- **Use authentication.** Do not run an unauthenticated public tunnel server unless you explicitly want a public service.
- **Use HTTPS** for a cleaner user experience and to avoid mixed-content issues in browsers.
- Consider restricting access further (IP allowlists, rate limits, separate SSH port, etc.) if you plan to expose this publicly.

---

## Appendix: Using a custom SSH identity

If your users don’t want to use the default SSH key, they can provide a key explicitly by adding `-i`:

```json
"args": [
  "...",
  "-i", "/path/to/id_ed25519",
  "...",
  "tun.example.com"
]
```

---

## 🏢 Enterprise & Managed Tunnel Solutions

While `sish` is a great open-source starting point for self-hosting, we recognize that some organizations have stricter environment requirements or need a more "turn-key" solution.

If your use case requires any of the following, we offer **Commercial Tunnel Licenses** and **Custom Private Relay** deployments:

* **Standard HTTPS Only (Port 443):** No need to open additional SSH ports (like `2222`). Our enterprise tunnel works entirely over HTTPS, making it compatible with existing corporate firewalls and load balancers.
* **Seamless Integration:** Access our integrated tunnel agent that works out-of-the-box within the `ffl` binary, eliminating the need for external client installations.
* **Audit & Compliance:** Centralized logging of active tunnels, transfer statistics, and IP allowlisting to meet security standards.
* **Dedicated Infrastructure:** Private relay instances ensuring your data residency and sovereignty requirements are fully met.

### ✨ Get in Touch
Have specific requirements or need a managed solution that "just works"? We're happy to help you find the best fit for your organization. 

Reach out to us at **[support@fastfilelink.com](mailto:support@fastfilelink.com)** to discuss custom integrations or enterprise licensing.
