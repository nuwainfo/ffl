# Comparison with Other File Transfer Tools

Most CLI tools like `croc` and `magic-wormhole` are built around a **paired one-to-one transfer session**.

`ffl` uses a different model: it creates a **standard HTTPS delivery link** that can be opened by a browser, downloaded with `curl` / `wget`, reused by multiple recipients, resumed, or embedded into another app.

This page starts with CLI-first tools, then compares `ffl` with app-first, server-hosted, browser-first, and sync-oriented tools.

---

## Table of Contents

- [Main comparison: CLI file transfer tools](#main-comparison-cli-file-transfer-tools)
- [The biggest difference: paired transfer vs HTTPS delivery link](#the-biggest-difference-paired-transfer-vs-https-delivery-link)
- [Hardcore comparison: connectivity, routing, and crypto model](#hardcore-comparison-connectivity-routing-and-crypto-model)
  - [Connectivity and routing](#connectivity-and-routing)
  - [Security model](#security-model)
- [App-first comparison: local-network sharing apps](#app-first-comparison-local-network-sharing-apps)
- [Server-hosted comparison: temporary upload services](#server-hosted-comparison-temporary-upload-services)
- [Browser-first comparison: web sharing tools](#browser-first-comparison-web-sharing-tools)
- [Sync and remote-copy tools](#sync-and-remote-copy-tools)
- [Where `ffl` fits](#where-ffl-fits)
- [References](#references)

---

## Main comparison: CLI file transfer tools

This is the primary comparison: ad-hoc, CLI-first file transfer tools.

**Legend:** ✅ = Yes · ❌ = No · ➖ = Depends / not clearly stated · ⭐ = standout

| Dimension | ffl | croc | magic-wormhole | sendme / iroh | portal |
|---|---:|---:|---:|---:|---:|
| 🌐 Receiver can use browser, no install | ✅⭐ | ❌ | ❌ | ❌ | ❌ |
| Receiver can use `curl` / `wget` | ✅⭐ | ❌ | ❌ | ❌ | ❌ |
| Clickable HTTPS URL handoff | ✅⭐ | ❌ | ❌ | ➖ | ❌ |
| 👥 Natural one-to-many sharing | ✅⭐ | ❌ | ❌ | ❌ | ❌ |
| Repeat downloads from same link | ✅⭐ | ➖ | ➖ | ➖ | ➖ |
| Resume interrupted downloads | ✅⭐ | ✅⭐ | ➖ | ✅⭐ | ➖ |
| Download limits / link lifetime controls | ✅⭐ | ➖ | ➖ | ➖ | ➖ |
| Human-verbal code / pickup flow | ➖ *(pickup code for recipient verification, not rendezvous)* | ✅⭐ | ✅⭐ | ❌ | ✅⭐ |
| P2P path when possible | ✅⭐ | ❌ | ✅ | ✅⭐ | ✅ |
| Relay fallback | ✅ | ✅⭐ | ✅ | ✅ | ✅ |
| Self-host / choose relay infra | ✅⭐ | ✅ | ✅ | ➖ | ✅ |
| Folder / directory transfer | ✅ | ✅ | ✅ | ✅ | ✅ |
| Multiple files / batch transfer | ✅ | ✅ | ✅ | ✅ | ✅ |
| stdin / piping support | ✅⭐ | ✅⭐ | ➖ | ➖ | ➖ |
| Sender can go offline after sharing | ✅⭐ *(upload mode)* | ❌ | ❌ | ❌ | ❌ |
| Recipient verification beyond shared link/code | ✅⭐ | ➖ | ➖ | ➖ | ➖ |
| Receipt / confirmation workflow | ✅⭐ | ❌ | ❌ | ❌ | ❌ |
| Single binary distribution | ✅⭐ *(APE; cross-OS single file)* | ✅ *(Go; per-platform binary)* | ❌ *(Python package)* | ✅ *(Rust; per-platform binary)* | ✅ *(Go; per-platform binary)* |
| Embeddable integration model | ✅⭐ *(binary engine: VFS + Hook)* | ❌ | ✅ *(library / protocol API)* | ➖ *(library-oriented ecosystem)* | ➖ |
| Platform file adapters, e.g. Android `content://` | ✅⭐ | ❌ | ❌ | ❌ | ❌ |

> 💡 **Short version:** `croc`-style tools are excellent for pairing two terminals. `ffl` is built around a reusable HTTPS link.

> 🔑 **Code note:** In `croc`, `portal`, and `magic-wormhole`, the code phrase is used to find and establish the transfer session. In `ffl`, the primary handoff is the HTTPS link; the pickup code is used as an optional recipient-verification step after the recipient opens the link.

> 🧳 **Single binary note:** this row compares whether the tool can be distributed as a single executable. `ffl` is unusual because its APE build is a cross-OS single file; Go/Rust tools usually provide one static-ish binary per target platform; `magic-wormhole` is primarily distributed as a Python package / OS package.

---

## The biggest difference: paired transfer vs HTTPS delivery link

Most CLI transfer tools are designed like this:

```text
sender runs tool  <->  receiver runs tool
one code, one session, usually one recipient
```

`ffl` is designed like this:

```text
sender creates an HTTPS link
    -> recipient A opens it in a browser
    -> recipient B downloads it with curl
    -> recipient C downloads it later
```

That changes the mental model.

With `croc`, `magic-wormhole`, `portal`, or similar tools, the receiver usually joins a paired transfer session using the same tool or compatible protocol.

With `ffl`, the output is a standard HTTPS link. That makes common sharing patterns feel natural:

- send one artifact to multiple testers,
- paste a temporary download link into chat or email,
- let recipients retry without restarting the workflow,
- use browser / `curl` / automation as the receiving side,
- optionally upload so the sender can go offline.

> ⭐ **Key distinction:** `ffl` is not only a “send this file to one other terminal” tool. It is closer to a temporary, resumable HTTPS delivery surface with P2P acceleration when possible.

---

## Hardcore comparison: connectivity, routing, and crypto model

This section is intentionally more technical. It focuses on what is on the wire, what is centralized, and which component provides which security property.

### Connectivity and routing

| Topic | ffl | croc | magic-wormhole | sendme / iroh | portal |
|---|---|---|---|---|---|
| Direct transport | WebRTC data channels | Not direct-first | Direct connection when possible | QUIC / iroh | Direct when reachable |
| NAT traversal | WebRTC NAT traversal | Mostly avoids NAT complexity through relay | Direct hints + relay fallback | QUIC hole punching + relay | Direct or relay |
| Relay role | HTTPS relay fallback | Relay carries the core traffic path | Transit relay for bulk data | Relay fallback | Relay fallback |
| Handoff model | HTTPS URL | Code phrase | Wormhole code | Ticket / dial info | Code phrase |
| Receiver protocol | Browser, `curl`, `wget`, or `ffl` | croc client | wormhole client | sendme / iroh client | portal client |
| One-to-many behavior | Natural link reuse | Not the primary model | Not the primary model | Not the primary model | Not the primary model |
| Offline sender option | Optional upload mode | No | No | No | No |

`ffl` prefers WebRTC P2P when possible. If direct P2P fails, the same HTTPS link can still work through relay fallback.

> ⚡ **Note:** Browser, `curl`, and `wget` downloads use the HTTPS path. For receiver-side P2P acceleration, use `ffl` to download the link.

### Security model

| Topic | ffl | croc | magic-wormhole | sendme / iroh | portal |
|---|---|---|---|---|---|
| Main trust / handoff primitive | HTTPS link + optional auth / recipient verification | Shared code phrase | Wormhole code / PAKE | Ticket / protocol identity | Code / pairing model |
| Key establishment | WebRTC DTLS; optional file-level E2EE | PAKE / code phrase | PAKE / wormhole code | TLS + iroh protocol | PAKE-style / protocol dependent |
| E2EE scope | Optional AES-256-GCM file-level E2EE | End-to-end encrypted transfer | End-to-end encrypted transfer | Encrypted transport / verified blobs | End-to-end encryption model |
| Integrity | Auto-checksum after download (CLI/browser); `/checksum` endpoint for manual BLAKE2b verification; AEAD tags in E2EE mode | Encrypted-channel integrity | Protocol-dependent encrypted transit | BLAKE3-verified blobs | Protocol-dependent |
| Relay / server visibility | Relay or upload storage stays zero-knowledge under E2EE | Relay sees metadata; contents encrypted | Mailbox / transit metadata exists | Relay metadata exists | Relay metadata exists |
| Metadata exposure | P2P may reveal peer IP; relay mode hides direct peer path | Relay sees both sides | Direct mode may reveal peer IP | Direct mode may reveal peer IP | Direct mode may reveal peer IP |

> ✅ **ffl checksum note:** `ffl` performs strict checksum verification after completion on both CLI and browser downloads. Advanced users can also fetch the expected checksum from the `/checksum` endpoint and verify the downloaded file manually with `b2sum`.

> 🔒 **Security note:** These tools optimize for different threat models. For sensitive transfers, use E2EE, recipient verification, short lifetimes, and download limits where available.

---

## App-first comparison: local-network sharing apps

These tools are usually optimized for nearby devices, same-LAN discovery, and friendly app UX. They are not bad alternatives; they solve a different job.

Examples: **LocalSend**, **LANDrop**, **Warpinator**, and platform-native tools such as **AirDrop** / **Quick Share**.

| Dimension | ffl | LocalSend | LANDrop | Warpinator | AirDrop / Quick Share |
|---|---:|---:|---:|---:|---:|
| Primary model | HTTPS link delivery | Nearby-device app sharing | LAN device sharing | LAN device sharing | Native nearby sharing |
| Best environment | Internet / mixed networks | Same LAN | Same LAN | Same LAN | Nearby native devices |
| Browser / `curl` receiver | ✅⭐ | ❌ | ❌ | ❌ | ❌ |
| Receiver app required | ❌ | ✅ | ✅ | ✅ | Built-in / platform-specific |
| Same-LAN UX | ✅ | ✅⭐ | ✅⭐ | ✅⭐ | ✅⭐ |
| Internet-ready link | ✅⭐ | ❌ | ❌ | ❌ | ❌ |
| Natural one-to-many link | ✅⭐ | ➖ | ➖ | ➖ | ❌ |
| CLI / automation friendly | ✅⭐ | ➖ | ❌ / limited | ❌ / limited | ❌ |
| Embeddable transfer engine | ✅⭐ | ❌ | ❌ | ❌ | ❌ |

> 📱 **Practical takeaway:** Local-network apps are great for nearby devices. `ffl` is better when you want an internet-ready HTTPS link that works with browsers, `curl`, automation, or embedded hosts.

---

## Server-hosted comparison: temporary upload services

These tools are upload-first: the sender uploads data to a server, then shares a download URL.

Examples: **transfer.sh**, **file.io**, **0x0.st**, **bashupload**, and **WeTransfer**.

`ffl` can also behave like temporary server delivery through upload mode, but its default model is P2P-first with relay fallback.

| Dimension | ffl | transfer.sh | file.io | 0x0.st | bashupload | WeTransfer |
|---|---:|---:|---:|---:|---:|---:|
| Default model | P2P-first link | Upload-first | Upload-first | Upload-first | Upload-first | Upload-first |
| Browser receiver | ✅⭐ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `curl` / CLI upload | ✅ | ✅⭐ | ✅ | ✅ | ✅ | ➖ |
| `curl` / `wget` receiver | ✅⭐ | ✅ | ✅ | ✅ | ✅ | ➖ |
| Sender can go offline | ✅ upload mode | ✅ | ✅ | ✅ | ✅ | ✅ |
| Direct P2P path before upload | ✅⭐ | ❌ | ❌ | ❌ | ❌ | ❌ |
| One-to-many download link | ✅⭐ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Self-hostable | ✅ relay / tunnel options | ✅⭐ | ❌ / service | ➖ | ➖ | ❌ |
| Server stores file contents | Optional upload only | ✅ | ✅ | ✅ | ✅ | ✅ |
| Embedded transfer engine | ✅⭐ | ❌ | ❌ | ❌ | ❌ | ❌ |

> ☁️ **Practical takeaway:** hosted services are simple temporary storage. `ffl` overlaps through upload mode, but it is not upload-first: it can start as live P2P delivery, fall back to relay, or become temporary hosted delivery when needed.

---

## Browser-first comparison: web sharing tools

Browser-first tools are great when both sides can open a web app and interact in real time.

Examples: **PairDrop**, **Snapdrop**, **Web Wormhole**, **FilePizza**, and **wormhole.app**.

| Dimension | ffl | PairDrop | Snapdrop | Web Wormhole | FilePizza | wormhole.app |
|---|---:|---:|---:|---:|---:|---:|
| Browser-first UX | ✅ | ✅⭐ | ✅⭐ | ✅⭐ | ✅⭐ | ✅⭐ |
| CLI sender | ✅⭐ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Browser receiver | ✅⭐ | ✅⭐ | ✅⭐ | ✅⭐ | ✅⭐ | ✅⭐ |
| `curl` / `wget` receiver | ✅⭐ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Standard HTTPS file link | ✅⭐ | ➖ | ➖ | ➖ | ➖ | ➖ |
| Natural one-to-many link | ✅⭐ | ➖ | ➖ | ➖ | ➖ | ➖ |
| Direct P2P path | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Automation / CI usage | ✅⭐ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Embedded transfer engine | ✅⭐ | ❌ | ❌ | ❌ | ❌ | ❌ |

> 🌐 **Practical takeaway:** Browser-first tools are convenient for interactive human sharing. `ffl` is more scriptable, link-oriented, and suitable for automation or app embedding.

---

## Sync and remote-copy tools

Tools such as Syncthing, rsync, and rclone solve a different problem.

| Tool family | Main purpose | Why it is different from `ffl` |
|---|---|---|
| Syncthing | Continuous device-to-device synchronization | Long-running sync, not temporary link delivery |
| rsync | Efficient remote copy / mirroring | Requires SSH or remote endpoint setup |
| rclone | Cloud / remote storage copy and sync | Backend-oriented, not ad-hoc recipient delivery |

> 🧭 **Scope note:** These are excellent tools, but they are not direct substitutes for temporary browser-ready file delivery links.

---

## Where `ffl` fits

Use `ffl` when you want:

- 🌐 a browser-ready HTTPS link,
- 👥 one link that can serve multiple recipients,
- 🔁 repeatable / resumable downloads,
- ⚡ P2P acceleration with relay fallback,
- ☁️ optional upload when both sides cannot stay online,
- 🔒 optional file-level E2EE and recipient controls,
- 🧩 an embeddable transfer engine for apps, agents, GUIs, or automation.

Use other tools when they better match the job:

- `croc`: simple CLI-to-CLI transfer with code phrase UX.
- `magic-wormhole`: mature wormhole-code workflow and PAKE-based handoff.
- `sendme` / iroh: modern QUIC / BLAKE3-verified transfer when both sides can use compatible tooling.
- LocalSend: nearby-device sharing on the same local network.
- transfer.sh-like tools: simple upload-first temporary hosting.
- Syncthing / rsync / rclone: continuous sync or remote-copy workflows.

**Summary:**

```text
croc / wormhole style:
  pair two endpoints and transfer

ffl style:
  create an HTTPS link and deliver to one or many receivers
```

`ffl` overlaps with CLI transfer tools, but its center of gravity is different: it is a **browser-compatible, P2P-first, one-to-many file-delivery engine** that can also be embedded into native apps, MCP servers, GUIs, and automation workflows.

---

## References

Official project pages:

- **ffl**: https://github.com/nuwainfo/ffl
- **croc**: https://github.com/schollz/croc
- **magic-wormhole**: https://magic-wormhole.readthedocs.io/
- **sendme**: https://github.com/n0-computer/sendme
- **iroh**: https://github.com/n0-computer/iroh
- **portal**: https://github.com/SpatiumPortae/portal
- **LocalSend**: https://github.com/localsend/localsend
- **LANDrop**: https://github.com/LANDrop/LANDrop
- **Warpinator**: https://github.com/linuxmint/warpinator
- **transfer.sh**: https://github.com/dutchcoders/transfer.sh
- **file.io**: https://www.file.io/
- **0x0.st**: https://0x0.st/
- **bashupload**: https://bashupload.com/
- **WeTransfer**: https://wetransfer.com/
- **PairDrop**: https://github.com/schlagmichdoch/PairDrop
- **Snapdrop**: https://github.com/in-fun/snapdrop
- **FilePizza**: https://github.com/kern/filepizza
- **Syncthing**: https://syncthing.net/
