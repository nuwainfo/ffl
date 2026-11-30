# FastFileLink (ffl)

### The Portable Data Delivery Layer

**For Humans, Applications, and AI Agents.**

[![License](https://img.shields.io/github/license/nuwainfo/ffl?style=flat-square)](./LICENSE)
[![Release](https://img.shields.io/github/v/release/nuwainfo/ffl?style=flat-square)](https://github.com/nuwainfo/ffl/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/nuwainfo/ffl/total?style=flat-square)](https://github.com/nuwainfo/ffl/releases/latest)
[![Docker Pulls](https://img.shields.io/docker/pulls/fastfilelink/ffl?style=flat-square)](https://hub.docker.com/r/fastfilelink/ffl)

**FastFileLink (FFL)** is a portable data delivery layer that turns files, folders, and streams into links. Share data directly from where it lives — a personal device, an application, a container, or an AI agent's workspace — without having to upload it to cloud storage first.

**One transfer engine, three ways to use it.** Built around standard HTTPS links, FFL combines native TCP/QUIC P2P, browser WebRTC, and HTTP(S) fallback. The recipient can be a person opening a browser, an application consuming a stream, or an agent retrieving an artifact. Direct sharing requires no account.

| For | What you can do | Get started |
| --- | --- | --- |
| **Humans** | Send photos, folders, and large files with a link anyone can open in a browser. | [Quickstart](#quickstart) · [Android app](https://play.google.com/store/apps/details?id=com.fastfilelink.wrapper) |
| **Applications** | Embed delivery in your software, stream generated data, distribute builds, and track transfer events. | [Python](https://github.com/nuwainfo/ffl-python) · [JavaScript (Node.js)](https://github.com/nuwainfo/ffl-js) · [Java](https://github.com/nuwainfo/ffl-java) · [Embedded Mode](#5--for-developers-embedded-mode) |
| **AI Agents** | Deliver reports to people, exchange datasets and checkpoints between agents, and hand off artifacts using links instead of putting large payloads into model context. | [ffl-mcp](https://github.com/nuwainfo/ffl-mcp) · [Automation Tips](#3--automation-tips) |

![FastFileLink architecture: three entry points, one shared transfer engine, and three transport paths to recipients](docs/architecture.svg)

### What makes FFL a data delivery layer?

The link is the interface; P2P is an optimization, not a requirement imposed on the recipient. FFL uses an ordinary HTTP-based delivery interface with public HTTPS links, upgrades to direct transfer where supported, and falls back to HTTP(S) when direct connectivity fails. That lets the same delivery fit a browser, a script, or an agent workflow without requiring them to run identical software.

- 📡 **Direct P2P sharing** — Native TCP/QUIC and WebRTC, with automatic relay fallback and resume support when the source supports it.
- 🧑‍💻 **Zero-install for recipients** — Download via modern browsers, `curl`, or `ffl`; ordinary HTTP clients use the HTTP(S) route.
- 📁 **Folder & batch transfers** — Stream large files, folders, or `stdin` without creating a ZIP or encrypted copy first.
- 🔐 **Optional end-to-end encryption** — Add `--e2ee` to protect file contents against passive relay observation and in optional server storage.
- 🚀 **Programmable delivery & verification** — CLI, JSON output, unified transfer events, language bindings, VFS, and [MCP](https://github.com/nuwainfo/ffl-mcp); verify recipients via pickup codes or public keys.
- 🏠 **LAN & continuous delivery** — Share locally with `default:lan`, publish new delivery folders with `--watch` / `--follow`, or manage multiple active shares with the daemon.
- 🧰 **Built-in & pluggable tunnels** (Cloudflare, ngrok, self-hosted) — Supports proxies like Tor.
- 🧱 **Portable and embeddable** — [Actually Portable Executable (APE)](https://justine.lol/ape.html), native builds for Windows, Linux and macOS, and Docker.
- ☁️ **Optional temporary upload to server** (account required) when both sides can’t be online simultaneously.

> 📊 **How does it compare to other tools?** See our [Comparison Guide](https://github.com/nuwainfo/ffl/wiki/Comparison-with-Other-File-Transfer-Tools).

👉 **Official site:** <https://fastfilelink.com>  
🛠️ **CLI website:** <https://cli.fastfilelink.com>

<details>
<summary><b>🌐 See a zero-install browser download (Click to expand)</b></summary>
<br>

The recipient doesn't need to install anything!  
Verify the P2P connection and download speed in a modern browser:

https://github.com/user-attachments/assets/fe0d6bc6-3116-4633-9c42-41566fe5fd30

</details>

---

## Table of Contents

- [Installation](#installation)
- [Quickstart](#quickstart)
- [Why APE and Native?](#why-both-ape-and-native-executables-exist)
- [CLI Reference](#cli-reference-short-version)
- [Features & Advanced Usage](#features--advanced-usage)
  - [1. E2EE & Authentication](#1--end-to-end-encryption--authentication)
  - [2. The "Digital Courier"](#2--the-digital-courier-secure-delivery-suite)
  - [3. Automation Tips](#3--automation-tips)
  - [4. Using Tunnels](#4--using-tunnels)
  - [5. For Developers: Embedded Mode](#5--for-developers-embedded-mode)
  - [6. Downloading with ffl](#6--downloading-with-ffl-wget-replacement)
  - [7. Server Upload](#7-%EF%B8%8F-upload-and-share-via-server-account-required)
- [Privacy & Security](#privacy--security)
- [How it Works & Motivation](#how-it-works--motivation)
- [Open Source & Contributing](#open-source--contributing)
- [Acknowledgements](#acknowledgements)

---

## Installation

You can download the [latest release](https://github.com/nuwainfo/ffl/releases/) for your system, or install a release from the command-line:

> ⚡ **Short URLs for convenience**
>
> We provide short domains for easier typing (or copy-pasting).
> * **Linux/macOS Install:** `curl -fsSL https://fastfilelink.com/install.sh | bash`
> * **Windows Install:** `iwr -useb https://fastfilelink.com/install.ps1 | iex`
> * **APE Binary:** `curl -fL https://fastfilelink.com/ffl.com -o ffl.com && chmod +x ffl.com`
> * **Docker (Quick Run):** `docker run --rm --network host -v $(pwd):/data fastfilelink/ffl`
>
> 🔒 **Security Note:** `fastfilelink.com/*` is only a redirect to GitHub. If you prefer, use the direct GitHub URLs below (checksums & GPG signatures available at the bottom).

### Option 1: Native Installs

> **Note:** Native builds are currently **x86_64 only** for Windows and Linux.
> **macOS** builds support both Intel and Apple Silicon (ARM64).
>
> Linux native releases offer glibc 2.28+ and 2.35+ builds; choose the highest baseline supported by your system. For musl-based Linux (e.g., Alpine), or **Linux ARM64** (e.g., Raspberry Pi), use **Option 2 (APE)**. See the [release assets](https://github.com/nuwainfo/ffl/releases/latest) for platform details.

**Linux / macOS**
```bash
curl -fsSL https://raw.githubusercontent.com/nuwainfo/ffl/refs/heads/main/dist/install.sh | bash
```
*Install for current user only:*
```bash
curl -fsSL https://raw.githubusercontent.com/nuwainfo/ffl/refs/heads/main/dist/install.sh | FFL_PREFIX="$HOME/.local" bash
```

**Windows (PowerShell)**
```powershell
iwr -useb https://raw.githubusercontent.com/nuwainfo/ffl/refs/heads/main/dist/install.ps1 | iex
```

After installation, you should have `ffl` on your `$PATH`:

```bash
ffl --version
```

### Option 2: The APE (Actually Portable Executable)

If you prefer a single-file binary that runs almost anywhere with zero dependencies:

**Linux / macOS**
```bash
curl -fL https://github.com/nuwainfo/ffl/releases/latest/download/ffl.com -o ffl.com 
chmod +x ffl.com
# You can now run it directly: ./ffl.com
# Tip: mv ffl.com ~/.local/bin/ffl to run it as 'ffl' from anywhere
```

**Windows (CMD / PowerShell)**
```powershell
curl.exe "https://github.com/nuwainfo/ffl/releases/latest/download/ffl.com" -o "ffl.com"
# Run as: .\ffl.com
# Tip: Move to a folder in your PATH to run from anywhere
```

### Option 3: Build from source

To run the open-source CLI from a checkout (Python **3.12**; native transport wheels depend on your platform):

```bash
conda create -n ffl python=3.12
conda activate ffl
pip install -r requirements.txt
python FFL.py --help
```

Native packaging scripts live in `dist/BuildCLI.sh` and `dist/BuildCLI.bat` and are run from `dist/`. They assume the maintainer's `FileShare` directory layout and additional build tooling; they are not a standalone build recipe for an arbitrary checkout. For a ready-to-run open-source APE build, download `fflo.com` from the releases.

### 🔐 Verifying Integrity (Optional)

For security-conscious users, we provide GPG signatures and checksums for all release artifacts.

<details>
<summary><strong>Verifying Integrity (GPG)</strong></summary>
  
These steps verify that the downloaded binary (e.g., ffl.com) matches the official release signed by our GPG key.

```bash
# 1. Import the public key
curl -sL https://raw.githubusercontent.com/nuwainfo/ffl/refs/heads/main/dist/ffl-release.signing.pub | gpg --import

# 2. Download checksums and signature
curl -LO https://github.com/nuwainfo/ffl/releases/latest/download/SHA256SUMS
curl -LO https://github.com/nuwainfo/ffl/releases/latest/download/SHA256SUMS.sig

# 3. Verify the checksum file itself
gpg --verify SHA256SUMS.sig SHA256SUMS

# 4. Verify the binary
# (Replace 'ffl.com' with your filename if you downloaded a native build)

# Linux:
grep "ffl.com" SHA256SUMS | sha256sum -c -

# macOS:
grep "ffl.com" SHA256SUMS | shasum -a 256 -c -
```

</details>


### 🆙 Keeping ffl Updated

You don't need to visit GitHub to get the latest features. `ffl` handles updates automatically, respecting your current build type (Native or APE).

```bash
ffl upgrade
```
> Note: If you installed ffl to a system directory (like /usr/local/bin), you may need to run this with sudo

---

## Quickstart

### 🔁 Share a file, folder, or stream

```bash
# Share a file or folder
ffl myfile.zip
ffl /path/to/folder

# Share multiple items at once 
# (use @files.txt for lists, or --exclude to filter files)
ffl file1.mp4 file2.jpg my_folder/

# Wildcard matching (also handled by ffl when the shell passes the pattern through)
ffl "*.txt"

# Pipe data from stdin, --name is optional
mysqldump my_db | ffl - --name "db_backup.sql"
```

You’ll get a shareable link like:
`https://4567.81.fastfilelink.com/abcd1234`

* **Recipient:** Can download via Browser or CLI (e.g., `curl -o file.zip <URL>`).
* **Method:** Current ffl clients negotiate direct **TCP/TLS (HTTPS) or UDP/QUIC**; browsers use **WebRTC**. Direct TCP uses TLS since v4.2.4. If a direct connection fails during a transfer, compatible clients can automatically resume over HTTP(S) when the source supports replay. Keep the sender running until delivery completes.

> **Note:** `curl` and `wget` use HTTP(S), not ffl's P2P negotiation. Public links normally use a relay; LAN links connect directly. Use `ffl` or the browser download page for `--e2ee` shares so contents can be decrypted.

> 💡Tip: Use `curl -JLO` or `wget --content-disposition` to automatically save with the correct filename.

> 💡**Pro Tip**: Piped streams (ffl -) cache to disk by default for resume support, but safely abort caching if space runs low. To completely bypass disk I/O for massive transfers, add `--stdin-cache off`.

### 🔁 Receive using `ffl`

```bash
ffl https://4567.81.fastfilelink.com/abcd1234
```

* Negotiates native **TCP/QUIC P2P** when supported, with WebRTC and HTTP(S) fallback as available.
* Automatically falls back and resumes over HTTP(S) after direct-transfer failures when the source supports replay. Use `--resume` when restarting an interrupted download; uncached streams have limited replay capability.

### 🏠 Share on your local network

```bash
ffl ./models --preferred-tunnel default:lan --e2ee
```

This prints a local `http://<LAN-IP>:<port>/<id>` link and bypasses public tunnel routing. Both devices must be able to reach that LAN address; allow the listening port through your firewall. LAN mode is an explicit choice, **not the default**. Its link uses HTTP, so use a trusted network and `--e2ee` for file-content encryption; the page and metadata are not protected by HTTPS.

Tunnel preferences persist. Restore normal internet sharing with `ffl --preferred-tunnel default`. For same-machine testing, use `default:loopback`.

### 🐳Docker:
```bash
# -v mounts your current dir to /data inside the container
docker run --rm --network host -v "$(pwd):/data" fastfilelink/ffl myfile
```

> **Note:**
> - The command prints a public HTTPS link. Keep the container running until the recipient downloads.
> - `--max-downloads 1` will stop after one download.
> - `--network host` is not strictly required, but adding it can greatly improve the success rate of WebRTC connections. Otherwise, the transfer may fall back to Relay, which is slower.

💡 Tip: Using Docker is ideal for environments where you cannot or do not want to execute external binaries. Just remember to mount your volumes.

For the complete command usage, please see https://hub.docker.com/r/fastfilelink/ffl

---

## Why Both APE and Native Executables Exist

The **APE** ([Actually Portable Executable](https://justine.lol/ape.html)) build is cross-platform and runs on many OSes by emulating a POSIX environment (via [Cosmopolitan Libc](https://justine.lol/cosmopolitan/)). This is powerful but makes platform-specific optimizations harder.

So ffl also ships **native builds**:

- Windows native build includes `winloop`
- Linux/macOS builds use `uvloop`
- Native builds can be smaller (e.g. no ARM64 inside x86_64 binary)
- In rare cases where the APE build has issues, native builds are a good fallback

If you just want “runs everywhere with zero setup”, use **APE**.  
If you care about maximum performance and smaller size on a specific platform, use **native**.
Don't worry too much about speed. In most cases, APE and native builds run almost equally fast. The main difference is binary size and platform-specific polish.

<details>
<summary><b>🧱 APE demo: Windows (x64) → Android (arm64)</b></summary>
<br>

This simple demo shows how I sent `ffl.com` from **Windows (x64)** to **Android (arm64)** and **used it directly** to transfer photos back.

![Demo](dist/demo.gif)

</details>

---

## CLI Reference (short version)

For full help: `ffl --help` or `ffl download --help`

### 🌐 Common Options
These options work for both **sharing** and **downloading**:

```
  --proxy PROXY         Proxy for supported outbound connections.
                        SOCKS5 and HTTP(S) CONNECT proxies support tunnel
                        connections and HTTP requests.
                        Formats:
                        - 127.0.0.1:9050 (defaults to SOCKS5, e.g., for Tor)
                        - socks5[h]://user:pass@host:port
                        - http[s]://user:pass@host:port
  --hook WEBHOOK_URL    Webhook URL or file path (e.g., events.jsonl) to monitor real-time transfer events.
  --log-level LEVEL     Set logging level (DEBUG, INFO, WARNING, ERROR) or path to config file.
  --log-file FILE       Append diagnostic logs to a file instead of the terminal (v4.2.5+).
  --enable-reporting    Enable error reporting to FastFileLink server for diagnostics. *Disabled by default.*
  --version             Show version information and enabled addons.
```

> **💡 Pro Tip (Tor Support):** You can route traffic through Tor using `--proxy 127.0.0.1:9050`.

### 📤 Sharing (Default)
Turn files, folders, or streams into a secure link.

```
ffl [options] [FILE_OR_FOLDER ...]

Options (most useful ones):

  --exclude PATTERNS        Exclude files/folders by name, glob, or regex (e.g., '*.log,re:\.env$').
  --max-downloads N        Auto-shutdown after N downloads (P2P mode). 0 = unlimited
  --timeout SECONDS        Auto-shutdown after timeout (P2P mode). 0 = no timeout
  --auth-user USERNAME     HTTP Basic Auth for downloads
  --auth-password PASSWORD HTTP Basic Auth for downloads
  --recipient-auth MODE    Recipient verification mode ('pickup', 'pubkey', 'pubkey+pickup', or 'email').  
  --alias ALIAS            Use custom alias as UID for sharing link
  --e2ee                   Enable end-to-end encryption
  --preferred-tunnel NAME  Remember tunnel: default, default:lan, default:loopback,
                           default:tcp, default:web, cloudflare, or a configured name
  --watch                  Publish new direct child folders as separate deliveries
  --watch-settle SECONDS   Wait for a new folder to stop changing (default: 5)
  --stdin-cache {on,off}    Control stdin disk caching (default: on)
  --invite                 Open invite page in browser with the sharing link
  --qr [FILE]              Display QR code in terminal (default) or save to FILE (e.g., qr.png)
  --name FILENAME          Specify custom download filename 
  --upload {3 hours,6 hours,12 hours,24 hours,72 hours,...} Upload to FastFileLink server and share via temporary storage
  --resume                 Resume a previously interrupted upload
  --pause PERCENTAGE       Pause upload at specific percentage (1–99, requires --upload)
  --json FILE              Output link and settings to a JSON file
  --disable-clipboard      Do not automatically copy the generated link to the clipboard
```

### 📥 Downloading
Download a file from an `ffl` link.

```
ffl download [options] <URL>
# or simply:
ffl <URL>

Options:
  --output PATH, -o PATH  Output file path (default: use filename from server)
  --resume                Resume incomplete download (like curl -C), otherwise overwrite existing file
  --follow                Keep fetching new deliveries from a --watch collection
  --auth-user USERNAME    Username for HTTP Basic Authentication (default: 'ffl')
  --auth-password PASSWORD Password for HTTP Basic Authentication
  --recipient-auth MODE   Recipient verification mode ('pickup', 'pubkey', or 'pubkey+pickup').
  --stdout                Write downloaded content to stdout instead of a file (useful for piping: | tar -xf -).
```

## Features & Advanced Usage

### 1. 🔒 End-to-end Encryption & Authentication

A tunnel forwards traffic; its operator may observe connection metadata and, without E2EE, file contents at the relay. E2EE is **off by default**. Enable it to protect file contents, especially when using relay fallback or optional server upload.

Enable E2EE so even the relay server cannot see your data:

```bash
ffl myfile.bin --e2ee
```

Example output:

```text
🔐 End-to-end encryption enabled

Establishing tunnel connection...

Please share the link below with the person you'd like to share the file with.
https://53969.852.fastfilelink.com/MZoWzhPl

Please keep the application running so the recipient can download the file.
Press Ctrl+C to terminate the program when done.
```

In this mode, every chunk is encrypted with a unique IV, tag and AAD.  
Even though WebRTC already uses DTLS, if `ffl` falls back to HTTPS relay, the tunnel server **still cannot decrypt** the data, because:

- Key exchange happens between peers  
- Relay only sees encrypted chunks (zero-knowledge)

Add HTTP Basic Auth on top (with or without `--e2ee`):

```bash
ffl myfile.bin --auth-user tom --auth-password mypassword
```

This prevents anonymous downloads even if the link leaks.

> 💡 **Pro Tip:** You can set the `FFL_AUTH_PASSWORD` environment variable. This keeps your password completely out of your shell history and the system's process list!

#### 🕵️ Ultimate Privacy & Anonymity (Tor + E2EE)

You can combine a Tor proxy, authentication, and E2EE to reduce IP exposure and protect file contents. Authorized recipients can still read the delivered data; this is not a guarantee of anonymity.

```
ffl --proxy "socks5h://127.0.0.1:9050" --auth-user tom --auth-password secret --e2ee myfile.bin
```

**What this achieves (🧅 Tor Mode):**

* **Relay Server is Blind:**
    * **No Data Access:** Thanks to `--e2ee`, the server only sees encrypted blobs.
    * **No IP Access:** Thanks to `--proxy` (Tor), the server only sees the Tor exit node's IP, not yours.
* **Recipient is Blind:**
    * **No IP Access:** The app automatically disables local P2P initiation (`--force-relay` is implied), so the transfer happens via the relay tunnel, hiding your real IP address from the recipient.
    * **Full WebRTC Block:** WebRTC signaling is **completely blocked** at the application level. Even if the recipient manually appends `?webrtc=on` to the URL, the connection will **never** upgrade to P2P. Your real IP is strictly hidden.
    * **No Unauthorized Access:** Protected by HTTP Basic Auth.

> **ℹ️ Note for Standard (Non-Tor) Proxies:**
> When using a standard proxy (e.g., corporate VPN), `ffl` prioritizes WebRTC for maximum transfer speed.
> * **Hide IP by default:** You can add `--force-relay` to route traffic via the relay. This effectively hides your IP for a normal session.
> * **The Caveat:** This is a "soft" privacy preference. The P2P capability remains active in the background, so a knowledgeable recipient could manually force a P2P connection (`?webrtc=on`).
> * **Need Tor-level strictness?** If you require **absolute server-side blocking** of WebRTC on standard networks (making P2P impossible regardless of recipient actions), please check the **Licensed Version**.
> *(We provide this strict blocking for **free** specifically for **Tor** connections to ensure user safety.)*

> **🛡️ MITM Protection & Relay Trust**
> `--e2ee` protects file contents against passive relay observation. Do not assume this alone authenticates the sender against an active man-in-the-middle attack; see the CLI's security work below.
> * **Track progress:** [Issue #4: Port Active MITM Resistance to CLI](https://github.com/nuwainfo/ffl/issues/4)
>
> You can choose your own trust anchor by switching to a third-party or self-hosted tunnel.
>
> ```bash
> ffl myfile.txt --preferred-tunnel cloudflare --e2ee
> ```
---

### 2. 📦 The "Digital Courier" (Secure Delivery Suite)

Moving beyond standard group passwords, `ffl` acts as a dedicated digital courier. It ensures your file is delivered *only* to the exact intended person, verified upon arrival, and guarantees package integrity.

**1. Require a Signature (Recipient Verification)**
Use the `--recipient-auth` flag to choose how the recipient proves their identity before downloading:
* **`pickup` (One-Time PIN):** Require a 6-digit code. If you don't set a custom `--pickup-code`, `ffl` will automatically generate a random one for you. Perfect for single, verified client deliveries.
* **`email` (OTP Verification):** The recipient must enter a One-Time Password sent to their inbox. This mode is implied by `--recipient-email` and requires an OTP API (configured with `--recipient-otp-api-base`, or supplied by an addon).
* **`pubkey` (Zero-Trust Identity):** Verify using a long-term RSA Public Key (`.fflpub`). Only the person holding the corresponding private key can unlock the download. 

```bash
# Example 1: Require a PIN (ffl will auto-generate a random 6-digit code for you)
ffl confidential.pdf --recipient-auth pickup

# Example 2: Require an Email OTP (--recipient-auth email is implied)
ffl confidential.pdf --recipient-email client@example.com --recipient-otp-api-base https://your-otp-server.example/api
```

**2. Key Generation & Instant Secure Share**
You can generate RSA keypairs directly via the CLI. Even better, you can use `--share` to instantly send the newly generated private key to your recipient securely (e.g., protected by a pickup code) so they are ready to receive your encrypted files.

```bash
# Generate a keypair named "clientA" and securely share the private key via a custom PIN
ffl keygen --name clientA --share --pickup-code 123456
```

**3. Proof of Delivery & Package Integrity**
Want to know exactly when your file lands and ensure it wasn't tampered with?
* **Receipts:** In builds with the Features addon and an eligible non-free account, use `--receipt` for email notification when a download finishes. Add `--receipt-confirm` to ask the receiver to acknowledge receipt.
* **Auto-Checksum:** Upon completion, a strict checksum verification is automatically performed on the receiver's end—**whether they download via the `ffl` CLI or a standard web browser**—guaranteeing the file wasn't corrupted in transit.
* **Manual Verification:** For advanced automation, you can query the file's metadata via the `/checksum` endpoint and verify it manually using standard tools like `b2sum`.

```bash
# 1. Fetch the expected Blake2b checksum from the API
curl https://<link>/<uid>/checksum

# 2. Verify your downloaded file manually
echo "<checksum_from_api>  myfile.zip" | b2sum -c -
```

**4. White-label Delivery Experience**
With the Brand addon (not included in `fflo.com`), customize the recipient's download page with your company logo and branding. 📖 **Learn more:** [White-label Configuration](https://github.com/nuwainfo/ffl/wiki/White-label-Configuration)


### 3. 🤖 Automation Tips

Workflows like this also pair naturally with tools such as [llamafile](https://github.com/mozilla-ai/llamafile).

For local LLMs and agent workflows, the useful distinction is **moving the artifact itself without staging it in cloud storage**. Share datasets, generated reports, or checkpoints over LAN/P2P, pass the link through your existing orchestration, and let the next worker fetch the bytes. Direct sharing has no cloud-storage quota; practical limits are your network, disk, and how long the sender stays available. Add `--e2ee` for file-content privacy across relay fallback.

For an agent-to-human handoff, share the generated report and return its browser link. For agent-to-agent delivery, start `ffl ./artifacts --e2ee --json handoff.json --hook events.jsonl`, pass the JSON `link` to the next worker, and have it run `ffl download <URL> --resume`. Your orchestrator owns link exchange and process lifetime; ffl handles the transfer.

Use [ffl-mcp](https://github.com/nuwainfo/ffl-mcp) to expose transfers as agent tools, or the CLI directly from scripts and CI. Hosts that need deeper control can use [embedded mode and VFS](#5--for-developers-embedded-mode). You can stop foreground sharing with `Ctrl+C`.

**Cloud agents and restricted networks:** When direct connections are unavailable in a managed sandbox, use `--preferred-tunnel default:web --force-relay`. HTTP CONNECT and SOCKS5 proxy support, along with custom CA bundles via `SSL_CERT_FILE`, help FFL operate in enterprise and agent environments. The configured network policy still applies; see [ffl-mcp](https://github.com/nuwainfo/ffl-mcp) for integration details.

**Lifecycle Control & JSON Output**

Use `--max-downloads` to auto-close the server after success:

```bash
ffl myfile.bin --max-downloads 1
# Automatically terminate after one successful download
```

Generate JSON for parsing in scripts (useful for dynamic pipelines):

```bash
ffl myfile.bin --json ffl.json --max-downloads 1 &
# ... logic to wait for file ...
LINK=$(jq -r .link ffl.json)
echo "Download link: $LINK"
```

> 💡 **Real-time Event Hooks:** If parsing a static JSON file isn't enough, you can use the `--hook` flag to stream real-time transfer events (progress, connection states, errors) directly to a local JSONL file or a Webhook. 👉 *See [For Developers: Embedded Mode](#5--for-developers-embedded-mode) for details.*

**Best Practice: Predictable URLs**

The biggest challenge in automation is often passing the generated URL to the receiver. 
You can solve this by creating a **Static URL** using a fixed tunnel and an alias.

* **Fixed Tunnel:** Ensure your tunnel domain is constant and points to a specific local port (see [Using Tunnels](#4--using-tunnels)).
* **Fixed Alias:** Use `--alias` to set a fixed path.

**Sender (CI Server):**
```bash
# Assumes 'my-fixed-tunnel' forwards traffic to localhost:8080
# URL will always be: https://my-fixed-tunnel.com/nightly-build
ffl --alias nightly-build --preferred-tunnel my-fixed-tunnel --port 8080 ./dist/app_v1.0.zip
```

**Receiver (Client/Deploy Server):**
```bash
# No need to parse logs or emails - the link is fixed!
ffl download https://my-fixed-tunnel.com/nightly-build
```

> **🔒 Security Note:**
> Since the URL is fixed/predictable, anyone who knows the alias can attempt to download the file.
> If you are concerned about the link leaking, **always** add password protection:
>
> `ffl --alias nightly-build --auth-user dev --auth-password secret ...`

**Continuous artifact delivery (`--watch` / `--follow`)**

```bash
# Sender: start watching an existing folder, then create a new child folder
ffl ./outbox --watch --watch-settle 5 --e2ee
# Now place a completed batch in ./outbox/build-001/ (use a new name per batch).

# Receiver: use the printed collection URL; ./incoming must already exist
ffl download <COLLECTION_URL> --follow --output ./incoming --resume
```

Only **new direct child folders** are published, once unchanged for the settle period (5 seconds by default). Existing folders are ignored at startup. Each delivery is a separate immutable share: do not modify it after publication. This is append-only delivery, not bidirectional sync or a mirror of edits/deletions. Keep the sender running; `--watch` does not support `--upload`. The receiver tracks completed deliveries in `.ffl-state` in the output directory; `--follow` cannot be combined with `--stdout`.

**Background sharing**

Use `ffl daemon` to start a background service, then run normal share commands. `ffl shares list` lists managed shares, `ffl shares stop <ID>` stops one, and `ffl daemon --stop` stops the service and its shares. With the Database addon enabled, `ffl shares history` shows past sharing activity. The daemon can manage concurrent shares over a shared tunnel, making it useful as a long-running delivery service. In builds with the GUI addon, the desktop dashboard also supports multiple shares and downloading FFL links.


### 4. 🚀 Using Tunnels

`ffl` supports various tunnels for NAT traversal. By default, `ffl` comes with a built-in tunnel called `default`.

The built-in tunnel supports both TCP (Bore) and Web Proxy routes. Web Proxy tunnels use WebSocket-based transport and support HTTP CONNECT proxies; dual-stack connection setup uses Happy Eyeballs (v4.2.5+).

The built-in tunnel can also be selected explicitly: `default:tcp` (Bore), `default:web` (web proxy), `default:lan` (local network), or `default:loopback` (this machine only). These select the link's routing, not a mandatory file-transfer protocol; native P2P negotiation is automatic.

- **🌐 Supported Tunnels**
  
  We currently support the following tunnel types:
  - [Cloudflare](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/)
  - [Ngrok](https://ngrok.com/)
  - [Localtunnel](https://theboroer.github.io/localtunnel-www/)
  - [Loophole](https://loophole.cloud/)
  - [Dev Tunnel](https://learn.microsoft.com/azure/developer/dev-tunnels/overview)
  - [Bore](https://github.com/ekzhang/bore)
  - [sish](https://ssi.sh/) (Public or Self-hosted)

   If you want to use any of these tunnels, make sure the tunnel program is already installed on your system. Once installed, no additional configuration is needed — simply set your preferred tunnel once using:
  ```
  ffl --preferred-tunnel cloudflare
  ```
  After setting it, you won’t need to modify the configuration file or add --preferred-tunnel in future commands — it will be remembered until you change it again.

- **➕ Adding or Modifying Tunnels**

  If you want to add a new tunnel or modify an existing one, edit the configuration file located in your home directory:
  ```
  ~/.fastfilelink/tunnels.json
  ```
  A full example configuration file:
  <details>
  <summary>Click to view example <code>tunnels.json</code></summary>
    
  ```json
  {
    "tunnels": {
        "cloudflare": {
            "name": "Cloudflare Tunnel",
            "binary": "cloudflared",
            "args": ["tunnel", "--url", "http://127.0.0.1:{port}"],
            "url_pattern": "https://[^\\s]+\\.trycloudflare\\.com",
            "timeout": 30,
            "enabled": true
        },
        "cloudflare-fixed": {
            "name": "Cloudflare Fixed Domain",
            "url": "https://my-tunnel.example.com",
            "enabled": false,
            "_comment": "Example of fixed URL tunnel, just specify the URL. Enable and set your own domain."
        },
        "ngrok": {
            "name": "ngrok",
            "binary": "ngrok",
            "args": ["http", "{port}", "--log", "stdout"],
            "url_pattern": "https://[^\\s]+\\.ngrok[^\\s]*",
            "timeout": 30,
            "enabled": true
        },
        "localtunnel": {
            "name": "LocalTunnel",
            "binary": "lt",
            "args": ["--port", "{port}"],
            "url_pattern": "https://[^\\s]+\\.loca\\.lt",
            "timeout": 30,
            "enabled": true
        },
        "loophole": {
            "name": "loophole",
            "binary": "loophole",
            "args": ["http", "{port}"],
            "url_pattern": "https://[^\\s]+\\.loophole\\.site",
            "timeout": 30,
            "enabled": true
        },
        "devtunnel": {
            "name": "Dev Tunnel",
            "binary": "devtunnel",
            "args": ["host", "-p", "{port}"],
            "url_pattern": "https://[^\\s]+\\.asse\\.devtunnels\\.ms",
            "timeout": 30,
            "enabled": true
        },
        "bore": {
            "name": "bore",
            "binary": "bore",
            "args": ["local", "{port}", "--to", "bore.pub"],
            "url_pattern": "bore\\.pub:\\d+",
            "timeout": 30,
            "enabled": true
        }
    },
    "settings": {
        "preferred_tunnel": "cloudflare",
        "fallback_order": ["cloudflare", "ngrok", "localtunnel", "loophole", "devtunnel", "bore", "default"]
    }
  }
  ```
  </details>

  About Fixed Tunnels:
  
  A fixed tunnel always uses the same URL instead of generating a new one each time.
  If you own a custom domain or a permanent Cloudflare tunnel address, you can add it to the config (as in cloudflare-fixed above), set
  ```
  "enabled": true,
  ```
  and replace the URL with your own. Once enabled, ffl will always use that fixed address.
  Note: When using a fixed tunnel, you must also specify the listening port, for example: `ffl myfile.bin --port 8080`
  
  **⚠️ Performance Note**

  `ffl`'s default tunnel is maintained to be as fast, stable, and unrestricted as possible. However, during heavy usage by multiple users, you may still experience lag or slowdowns.
  
  If this happens, try another tunnel or your own relay. Performance and provider limits depend on the route; no public relay can guarantee unlimited throughput.

  **🛡️ Self-Host Your Own Relay / Tunnel**

  For ultimate privacy or corporate compliance, you can self-host your own relay infrastructure using **sish**. This allows you to:
  * **Relay Control:** Choose where relayed file traffic passes. NAT discovery may still use configured STUN/TURN services.
  * **Custom Branding:** Use your own domain (e.g., `https://share.yourcompany.com`).
  * **Enhanced Security:** Control your own TLS certificates and access policies.

  👉 **Check out the guide:** [How to self-host a sish tunnel for ffl](https://github.com/nuwainfo/ffl/wiki/Self%E2%80%90host-a-sish-tunnel)


**Custom ICE servers:** Configure `~/.fastfilelink/ice.json` to select your own STUN/TURN services. The `ice_servers` array contains objects with `urls` and optional TURN `username` and `credential` fields. WebRTC supports STUN/TURN; native P2P uses the STUN entries. Without a usable configuration, FFL uses its built-in defaults.

### 5. 🔌 For Developers: Embedded Mode

`ffl` is the executable form of the FFL delivery engine, not just a standalone CLI. Embed that same engine in your application using language bindings or the lower-level Embedded Mode interfaces. The application controls its own data sources, user experience, and transfer lifecycle while FFL handles delivery.

* **Virtual File System (`--vfs` / `vfs://`)**: `--vfs` exposes a local source through a VFS server. Embedded hosts can also implement the VFS protocol for sources such as Android's `content://` providers and pass a `vfs://` URI to ffl for sharing.
* **Event Hooks (`--hook`)**: Monitor transfer progress, connection status, and errors in real-time. While the standard usage takes a **Webhook URL** to POST events, you can also provide a **local file path** to stream events as JSON Lines (JSONL)—perfect if you want to parse logs directly without setting up a dedicated server.

```bash
# Example: Stream real-time events to a local JSONL file instead of a Webhook
ffl ./artifacts --hook events.jsonl
```

**Unified transfer events (v4.2.3+):** Instead of implementing separate lifecycle handlers for HTTP, WebRTC, TCP and QUIC, integrations can subscribe to the common event names:

| Event | Meaning |
| --- | --- |
| `/share/available` | Share is ready |
| `/transfer/create` | Transfer started |
| `/transfer/progress` | Transfer progress |
| `/transfer/complete` | Transfer completed |
| `/transfer/fail` | Transfer failed |

Transport-specific events remain available for diagnostics and advanced integrations.

**Language bindings & integrations:**

| Integration | Runtime |
| --- | --- |
| [ffl-python](https://github.com/nuwainfo/ffl-python) | Python |
| [ffl-js](https://github.com/nuwainfo/ffl-js) | JavaScript / Node.js |
| [ffl-java](https://github.com/nuwainfo/ffl-java) | Java |
| [ffl-mcp](https://github.com/nuwainfo/ffl-mcp) | MCP-compatible AI agents |

The language bindings are built on [APEBind](https://github.com/nuwainfo/apebind) and reuse the bundled FFL executable. A browser-hosted sender using [unkernel](https://github.com/pithings/unkernel) and browser-native WebRTC has also been prototyped; browser support in ffl-js is a development direction, not a released SDK API.

**Real-world Validation:**
This architecture powers both our [Official Android App](https://play.google.com/store/apps/details?id=com.fastfilelink.wrapper) and our [MCP Server (ffl-mcp)](https://github.com/nuwainfo/ffl-mcp).

Both implementations bundle the **APE version (`ffl.com`)** as their core engine and utilize `--hook` to precisely track sharing and download progress, ensuring a seamless and responsive user experience even in complex mobile or AI-driven environments.

> 📖 **Developer Resources:**
> * [Embedded Mode & Event Hooks](https://github.com/nuwainfo/ffl/wiki/Embedded-Mode-&-Event-Hooks)
> * [VFS Implementation Guide](https://github.com/nuwainfo/ffl/wiki/VFS-Implementation-Guide)


**Extending the engine:** External Python addons can extend FFL through its addon and event system, including reader creation hooks. Configure `extra_addons` and optional `addon_folders` in `~/.fastfilelink/addons.json`; the adjacent `addons/` directory is also searched. External addons must be explicitly enabled by name. Only load code you trust, and use dependencies compatible with your build.

### 6. 📥 Downloading with ffl (wget replacement)

ffl can also act like an HTTP download tool:

```bash
ffl https://zh.wikipedia.org/static/images/icons/wikipedia.png
# Saved as wikipedia.png
```

For any URL, you can use `--resume` to continue an interrupted download:
```bash
ffl https://zh.wikipedia.org/static/images/icons/wikipedia.png -o wikipedia.png --resume
```

If the URL is a **FastFileLink** link, `ffl` adds extra benefits:
- Negotiates native TCP/QUIC P2P when supported, or WebRTC
- Falls back to HTTPS relay if needed
- Supports resume via `--resume` just like normal downloads

```bash
ffl https://53969.852.fastfilelink.com/MZoWzhPl -o myfile.bin
# If interrupted:
ffl https://53969.852.fastfilelink.com/MZoWzhPl -o myfile.bin --resume
```

**Piping & Zero Disk Footprint (`--stdout`)**
For DevOps, server migrations, or automated workflows, you can redirect the downloaded payload directly to standard output. This bypasses local disk I/O entirely, allowing you to process data on the fly.

```bash
# Download and extract an archive directly into a specific folder
ffl https://<link> --stdout | tar -xf - -C /restore/path

# Stream a downloaded database backup directly into MySQL
ffl https://<link> --stdout | mysql -u root my_database
```

### 7. ☁️ Upload and share via server (account required)

If you can't keep your device online or both sides cannot be online at the same time, you can upload once and share a server-hosted link.

```bash
ffl myfile.zip --upload "1 day"
```

- File is temporarily uploaded to our server.
- Download link is valid for the chosen duration (e.g., `"1 day"`).

**🔐 Zero-Knowledge Encryption (E2EE)**

When using `--upload` combined with `--e2ee`, our **Zero-Knowledge** policy is strictly enforced.
Unlike P2P mode where keys are exchanged transparently, the server **cannot** store the decryption key for uploaded files. If we did, we could read your data.

Therefore, you will receive a separate **Encryption Key** that you must share securely offline:

```bash
[2025-11-27 08:18:21] All chunks uploaded successfully, waiting for server verification...

===================================================================
⚠️  IMPORTANT: ENCRYPTION KEY
===================================================================
This file has been encrypted. You MUST share the encryption key below
with recipients via a SECURE CHANNEL (not the same as the download link).

Without this key, the file CANNOT be decrypted.
Note: Appending #<key> to the URL works but is less secure and not recommended.
===================================================================
Encryption Key: UWanqCFbbQ6vaH0GkK/yEGFNFpj6vFxho4ChSkRR2v8=
===================================================================
```

**🛠️ Advanced Link Management**

Uploading to the server unlocks additional management features via a dedicated settings link (e.g., `https://.../settings`):
* **Traffic Logs:** View download history and stats.
* **Live Control:** Change the password or disable the link instantly without re-uploading.
* **Redirect Rules:** Modify where the link points to.
* **White-label UI:** Customize your company logo and branding for the recipient's download page directly from the server dashboard.

...and more! For a complete list of server-side features, please visit the [this article](https://fastfilelink.com/static/blog/benefits_of_using_server_upload.html).

**Requirements & Access**

This upload feature requires a registered account. You can claim a **[Free Account here](https://pixiu.nuwainfo.com/cart/product/18/add/?returnUrl=https%3A%2F%2Ffastfilelink.com)** to get started immediately, or view our [Pricing](https://fastfilelink.com/#pricing) for advanced usage and higher-tier plans.

```bash
ffl register  # Register a new account / Get license
ffl login     # Login with email and OTP
ffl status    # Check account status & points
ffl logout    # Logout and clear credentials
```


## Privacy & Security

**We believe privacy should be the default, not an option you have to dig for.**

### 🔒 Zero Telemetry by Default

The CLI disables diagnostic reporting by default. This does not mean normal internet sharing makes no external connections: tunnel setup, signaling, and NAT discovery can contact network services. Use `default:lan` for direct local-network sharing.

While Sentry (error tracking) is included in the binary, **error reporting is strictly disabled by default for the CLI**. No crash logs or diagnostic data are sent to us unless you explicitly run with `--enable-reporting` to help debug a specific issue.

> If you prefer a clean binary, please refer to [Open Source & Contributing](#open-source--contributing).

### 🌐 Decentralized by Design

By default, `ffl` uses built-in public tunnel infrastructure to expose its link and signaling endpoints. **But you're not locked in.**

You can choose a third-party tunnel provider (Cloudflare, ngrok, bore, etc.) or your own tunnel. Direct P2P payloads travel between peers; fallback traffic passes through the selected relay. Discovery may also contact configured STUN/TURN servers. Cloud storage is only used when you explicitly choose `--upload`.

> Your overall privacy will then depend on the tunnel provider, your network/ISP, and your local system configuration.

### 🏠 Self-Hosted Infrastructure
If you require maximum privacy or need to comply with strict corporate policies, `ffl` supports using your own infrastructure:

* Self-Hosted Tunnel: Run your own relay server using **sish** to control the relay route. Review STUN/TURN configuration too if you need to control all discovery infrastructure.
* Private Relay: Control your own domain, TLS certificates, and access logs.

👉 **Step-by-step guide:** [Self-host a sish tunnel for ffl](https://github.com/nuwainfo/ffl/wiki/Self%E2%80%90host-a-sish-tunnel)

### 🛡️ Additional Security Controls

For maximum privacy and security, `ffl` provides:

* **[End-to-End Encryption](#1--end-to-end-encryption--authentication)** — Enable `--e2ee` to protect file contents from relays; connection metadata remains visible
* **[Password Protection](#1--end-to-end-encryption--authentication)** — HTTP Basic Auth for download links
* **[Tor Support](#%EF%B8%8F-ultimate-privacy--anonymity-tor--e2ee)** — Route traffic through Tor via SOCKS5 for IP-level anonymity

See [Features & Advanced Usage](#features--advanced-usage) for complete details.

## How it works & Motivation

At its core, FFL separates the delivery interface (HTTP links and signaling) from the transport used to move the data. The same link works across human, application, and agent workflows.

In short, `ffl` starts a small HTTP server on your machine, which also acts as a WebRTC signaling server.  
Then it exposes that local server through a tunnel so that the outside world can reach it, or directly on your LAN with `default:lan`. Native ffl receivers can negotiate TCP/QUIC; browser receivers use WebRTC, with HTTP(S) fallback when needed.

### Why build this?

Every time I needed to move files in and out of a container, it was painful:

- The container usually has almost nothing installed.
- It sits behind the host’s NAT and other layers of isolation.
- I don't always have convenient shared volumes, and SFTP is typically only available on the server side, not inside the container.
- Even `docker/podman cp` is a hassle, it requires host access and multiple steps just to get a file to my local machine.

The most practical trick I kept using (without extra infrastructure) was:

1. Install a tunnel tool inside the container (e.g. `bore`, `cloudflared`, etc.).
2. Run a simple HTTP file server like `python -m http.server`.
3. Use the tunnel URL from outside to pull the files out.

It's not the only solution, and definitely not the "most elegant", but it works extremely well in my environment.  
The reverse direction (sending files *into* the container) is similarly clumsy, because my development machines are usually desktops or laptops sitting behind various layers of NAT.
This makes pushing files into the container just as inconvenient as pulling them out. In practice you often need to rely on shared volumes or indirect tunnels instead of a simple, direct transfer.

I wanted a one-command solution that bundles these pieces together. That’s how `ffl` was born.

---

### Why WebRTC, and why not just tunnel everything?

Sending large files purely through tunnels isn't ideal. For example, a database dump or log archive can easily reach multiple gigabytes. If the relay server is in the US, transferring from Taiwan to Japan would inefficiently detour through the US, slowing things down. In addition:

- Server storage is expensive.  
- Zipping/tarring first is slow, and requires extra disk space.  
- Pushing everything through a relay path is often unnecessary and inefficient.  

If we can use **WebRTC** to stream files directly between peers, that's much better, especially because browsers can talk WebRTC natively.

Another motivation: this tool is genuinely useful day-to-day, especially when you need to send tens or hundreds of gigabytes (see blog: [*How FastFileLink Was Born*](https://fastfilelink.com/static/blog/how_fastfilelink_was_born.html#how_fastfilelink_was_born)).  
But real life is messy: sometimes the other side cannot be online at the same time as you. In that case, the **temporary upload to server** feature becomes necessary (see blog: [*How Do You Send a 50GB Holiday Photo Album?*](https://fastfilelink.com/static/blog/how-to-send-50gb-holiday-photos.html#how-to-send-50gb-holiday-photos)).
Traditional cloud drives like Google Drive aren't ideal here, since they require long-term storage plans for what is often just a one-time transfer.

---

### Porting to Cosmopolitan Libc (APE)

A big driver behind the Cosmopolitan Libc / APE work was very simple:  
I wanted a way to send my phone photos to my family easily, on almost any device 😅

The default WebRTC engine uses [ffl-datachannel](https://github.com/nuwainfo/ffl-datachannel), built on libdatachannel, libjuice, and usrsctp with GnuTLS for hardware-accelerated encryption where supported. It replaces the earlier aiortc implementation as the default. Native TCP/TLS and QUIC transport is provided by [ffl-p2p](https://github.com/nuwainfo/ffl-p2p). TCP and UDP negotiation paths recover independently, and the delivery engine can fall back to HTTP(S) rather than requiring a direct connection.

The APE foundation is being opened through [python-ape](https://github.com/bear0330/python-ape) and [pythoncosmofy](https://github.com/bear0330/pythoncosmofy). The APE build uses embedded OpenSSL 3.6 (introduced in v4.2.2), and recent releases include Android and ARM64 compatibility fixes. See the [release notes](https://github.com/nuwainfo/ffl/releases) for platform and build changes; the APE packaging process is not fully contained in this repository.

---

## Open Source & Contributing

This repository provides the **open-source FastFileLink core and CLI**, licensed under the **Apache License 2.0**. The CLI is one way to use the delivery engine; the language bindings and MCP integration provide other entry points.

The following components are **not open source** (at least for now):

- GUI and Upload addons  
- Upload server and APIs

You may notice that even though these parts are not present in this open-source repo, the executable you download might still show that certain addons are "loaded". That's because:

- I want you to be able to **turn on upload features at any time**.
- If you already have an account, you can use them immediately.
- And honestly, if you like the tool, I hope you'll consider supporting the project 🙂

If you prefer an executable that behaves **strictly identical** to what is in this open-source repo, you have a few options:

- Download `fflo.com` (a CLI-only APE build), or  
- Build a native version yourself directly from this source.

You can also control addons via configuration. For example:
```bash
echo '{"disabled": ["API"]}' > ~/.fastfilelink/addons.json
```

Without the API addon, other addons that depend on it cannot load either.  
This gives you an executable whose behavior matches the open-source version exactly.

If you are not interested in anything beyond the free version, but still want to support the project, you can also sponsor it on GitHub.  
Either way, I'll keep maintaining and improving `ffl`. 💙

---

## Acknowledgements

FastFileLink has gone through many iterations and stands on the shoulders of a lot of great work. Special thanks to:

- [aiortc](https://github.com/aiortc/aiortc)  
- [Cosmopolitan Libc](https://github.com/jart/cosmopolitan)  
- [superconfigure](https://github.com/ahgamut/superconfigure)  
- [python-mbedtls](https://github.com/Synss/python-mbedtls)  
- [bore](https://github.com/ekzhang/bore)

...and everyone who has tested the tool, reported bugs, suggested improvements, or simply used it in creative ways. 🙏  
I also relied on many other excellent libraries along the way. They’re all very cool and deserve credit here too.
