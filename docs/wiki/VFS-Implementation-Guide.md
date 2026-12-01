# VFS Implementation Guide

This guide explains how to use the `ffl` VFS protocol to expose files, folders, Android `content://` URIs, or other non-standard data sources to the `ffl` transfer core.  
> 💡 **Tip:** If your program can provide file-like data but `ffl` cannot read it directly as a normal path, VFS is the bridge.

---

## 1. What is VFS?

VFS means **Virtual File System**.

In normal CLI usage, `ffl` reads directly from a local file or folder:

```bash
ffl ./photo.jpg
ffl ./my-folder
```

That works well on desktop systems where files are available as normal filesystem paths. However, embedded environments often work differently.

For example:

- Android apps often receive files as `content://` URIs instead of real paths.
- A mobile app may receive multiple selected media files that do not belong to one real folder.
- A GUI may manage files through its own permission layer.
- A server or MCP-style host may want to expose generated content without writing everything to disk first.
- A parent application may want to provide previews, thumbnails, or manifests using platform-native APIs.

VFS solves this by letting the host application expose a small local HTTP filesystem. `ffl` then reads from that filesystem using a `vfs://...` URI.

```text
Host App / Android Service / GUI / MCP Server
        │
        │ exposes files through local HTTP
        ▼
  http://127.0.0.1:<port>
        │
        │ represented to ffl as
        ▼
  vfs://127.0.0.1:<port>
        │
        ▼
      ffl core
```

> 🧩 **Design idea:** `ffl` does not need to understand Android Storage Access Framework, app sandboxes, document providers, virtual folders, or media thumbnail APIs. The host application translates those platform-specific resources into the VFS protocol.

---

## 2. When should you use VFS?

Use VFS when the data source is not a simple local path, or when the parent application wants more control over how files are exposed.

Good use cases include:

- Sharing Android `content://` files or folders.
- Sharing multiple selected files as one virtual folder.
- Sharing files from a sandboxed app environment.
- Exposing generated or transformed content through an app-controlled reader.
- Providing native preview support such as `/manifest`, `/thumb`, or file-by-hash access.
- Avoiding temporary TAR/ZIP packing before transfer.

You usually do **not** need VFS when:

- The input is already a normal readable file path.
- You are using `ffl` directly from a terminal.
- You only need ordinary CLI sharing.
- You do not need platform-specific file access or preview integration.

> ✅ **Rule of thumb:** If `ffl` can safely open the file path directly, use the normal path. If your app owns the file access and `ffl` needs a bridge, use VFS.

---

## 3. The basic VFS workflow

At a high level, VFS has two steps.

### Step 1: Start a VFS server

The VFS server listens on loopback, usually:

```text
http://127.0.0.1:<port>
```

It provides a small HTTP API for metadata, directory listing, stat, open, and byte streaming.

### Step 2: Give `ffl` the `vfs://` URI

Instead of giving `ffl` a normal path, the host gives it:

```text
vfs://127.0.0.1:<port>
```

Then `ffl` reads the virtual filesystem as if it were reading a file or folder.

```text
Your App
  ├─ starts VFS server
  ├─ gets vfs://127.0.0.1:<port>
  └─ starts ffl with that URI

ffl
  ├─ calls /meta
  ├─ calls /list, /stat, /open as needed
  └─ streams file bytes through /file
```

---

## 4. Built-in CLI VFS mode

The `ffl` CLI can start a VFS server directly:

```bash
ffl share ./my-folder --vfs
```

In this mode, `ffl` starts the VFS server and prints a `vfs://...` URI instead of creating a normal HTTPS share link immediately.

This is useful for testing and integration workflows. The high-level integration test follows this pattern:

1. Start VFS mode with `--vfs` and get a `vfs://` link.
2. Share that `vfs://` link using normal `ffl` sharing.
3. Download the final HTTP link and verify file integrity.

For folders, the test verifies that the downloaded result is a valid ZIP and that the extracted file hashes match the originals.

> 🧪 **Validation:** The repository tests cover basic file sharing, folder sharing, and authenticated VFS sharing. This is important because VFS is not only a protocol idea; it is tested as a complete share-download-verify workflow.

### CLI limitations

Current CLI VFS mode is intentionally narrow:

- It is for P2P sharing.
- It cannot be combined with `--upload`.
- It expects a single file or folder path.
- It does not support stdin input.
- It does not support multiple path arguments directly.

That is the right tradeoff for the CLI. More advanced cases, such as Android multi-file sharing, are better handled by an embedded host application that provides its own VFS server.

---

## 5. VFS protocol overview

A VFS server is just a local HTTP server with a small set of endpoints.

| Endpoint | Purpose |
|---|---|
| `GET /meta` | Returns root metadata such as display name, root ID, and whether the root is a folder. |
| `GET /list?id=<dirId>` | Lists children of a directory. |
| `GET /stat?id=<docId>` | Returns metadata for a file or directory. |
| `GET /open?id=<fileId>` | Opens a file logically and returns its size. |
| `GET /file?id=<fileId>` | Streams file bytes. Supports HTTP Range. |

A minimal `/meta` response looks like this:

```json
{
  "ok": true,
  "folderName": "Photos",
  "rootId": "1",
  "rootIsDir": true
}
```

A `/list` response looks like this:

```json
{
  "ok": true,
  "entries": [
    {
      "id": "2",
      "name": "photo.jpg",
      "isDir": false,
      "size": 123456,
      "mtime": 1710000000.0
    }
  ]
}
```

A `/file` response is not JSON. It returns raw bytes.

> ⚡ **Performance Note:** `/file` should support `Range: bytes=start-end`. This allows efficient streaming, seeking, retrying, preview reads, and large-file transfer without loading the entire file into memory.

---

## 6. Why use IDs instead of paths?

VFS uses IDs such as `1`, `2`, `mf:0`, or platform document IDs instead of exposing raw paths everywhere.

This has several advantages:

- The host application can hide real filesystem paths.
- Android `content://` documents can be represented naturally.
- A virtual folder can contain files that do not share a real parent directory.
- The VFS server can keep internal mappings from IDs to real files, URIs, or generated resources.
- The client does not need to understand platform-specific identifiers.

For example, in Android multi-file mode, several independent `content://` URIs can be exposed as one virtual folder:

```text
Virtual folder: media
  ├─ mf:0 → content://.../image1.jpg
  ├─ mf:1 → content://.../video1.mp4
  └─ mf:2 → content://.../image2.jpg
```

From `ffl`'s point of view, this is just a folder with three files.

From Android's point of view, each file is still opened through `ContentResolver` with proper app permissions.

---

## 7. Implementing a minimal VFS server

A minimal VFS server needs to do five things.

### 1. Bind to loopback

Bind to `127.0.0.1`, not a public interface.

```text
http://127.0.0.1:<random-port>
```

The built-in Python VFS server also binds to loopback by default. The Android implementation follows the same pattern by creating a `ServerSocket` on `127.0.0.1` and returning a client URI like:

```text
vfs://127.0.0.1:<port>
```

> 🔒 **Security Note:** VFS is meant to be a local bridge between the host application and `ffl`. Do not expose the VFS server to the LAN or the public internet unless you have a very specific reason and proper authentication.

### 2. Return root metadata

Implement `/meta` first. This tells `ffl` what the root is.

For a single file:

```json
{
  "ok": true,
  "folderName": "photo.jpg",
  "rootId": "root",
  "rootIsDir": false
}
```

For a folder:

```json
{
  "ok": true,
  "folderName": "Photos",
  "rootId": "1",
  "rootIsDir": true
}
```

### 3. List folders deterministically

`/list?id=<dirId>` should return children in a stable order.

Sorting by name, then by ID, is a good default:

```text
entries.sort by (name, id)
```

This makes folder traversal predictable and helps tests stay stable.

### 4. Provide stat and open

`/stat` returns metadata for both files and folders.  
`/open` confirms that a file can be opened and returns the size.

Keep these operations lightweight. They may be called frequently.

### 5. Stream bytes with Range support

`/file?id=<fileId>` should support full-file streaming and partial streaming.

When no `Range` header is present, return `200 OK` and the full content.

When `Range: bytes=start-end` is present, return:

```text
206 Partial Content
Accept-Ranges: bytes
Content-Range: bytes start-end/total
Content-Length: <length>
```

This is one of the most important parts of the protocol.

> 🚫 **Avoid:** Reading the entire file into memory before responding. Stream in chunks instead.

---

## 8. Android example: `content://` to `vfs://`

Android is the most important real-world example for VFS.

On Android, a user may select a file or folder through the system picker. The app receives a `content://` URI, not a traditional path. Many CLI tools cannot read that URI directly.

The Android wrapper solves this by starting a local VFS server inside the app process:

```text
Android content:// URI
        │
        ▼
VfsServer opens it through ContentResolver
        │
        ▼
vfs://127.0.0.1:<port>
        │
        ▼
ffl subprocess reads through VFS
```

The service decides which path to take:

| Input type | Behavior |
|---|---|
| Normal local path | Start a hook event server and launch `ffl` with the path. |
| Single `content://` URI | Start `VfsServer`, get `vfs://...`, launch `ffl` with that URI. |
| Multiple selected `content://` URIs | Start multi-file `VfsServer`, expose them as one virtual folder, launch `ffl` with that URI. |

This keeps the Android-specific logic in Android code, while `ffl` continues to behave like a transfer engine.

> 📱 **Real-world result:** The Android wrapper uses VFS to share files and folders selected through Android's storage APIs without requiring `ffl` to understand Android `content://` directly.

---

## 9. Multi-file mode: turning selected files into a virtual folder

Mobile users often select multiple photos or videos from different locations. These files may not belong to a single real directory.

Without VFS, the app might need to copy them into a temporary folder or pack them into an archive before sharing. That is slower, uses storage, and complicates cleanup.

With VFS, the app can expose them as a virtual folder:

```text
Selected files:
  content://image/123
  content://video/456
  content://image/789

Virtual VFS root:
  media/
    image1.jpg
    video1.mp4
    image2.jpg
```

In the Android implementation, multi-file mode stores the selected URI list and assigns stable virtual IDs such as `mf:0`, `mf:1`, and `mf:2`. The `/list` endpoint returns these as normal files. When `ffl` asks for `/file?id=mf:1`, the server opens the corresponding `content://` URI and streams it.

> 💡 **Tip:** Multi-file VFS mode is a good pattern for any platform where selected files are a list of handles, not a real folder.

---

## 10. Folder mode and ZIP output

When the VFS root is a folder, `ffl` can traverse it using `/list`, `/stat`, and `/file`. The final download can be represented as a ZIP, just like normal folder sharing.

The VFS integration test verifies this by:

1. Creating a test folder with files.
2. Starting VFS mode for that folder.
3. Sharing the `vfs://` link.
4. Downloading the result as a ZIP.
5. Extracting the ZIP.
6. Comparing file hashes with the originals.

This is a useful mental model: **VFS changes how `ffl` reads the source, not what the receiver gets.**

---

## 11. Authentication

The built-in VFS server supports HTTP Basic Authentication.

A test case covers this flow:

1. Start VFS with `--auth-user` and `--auth-password`.
2. Verify that authentication is enabled.
3. Verify that the password is not printed inside the plain `vfs://` link.
4. Build an authenticated VFS URI when needed:

```text
vfs://user:password@127.0.0.1:<port>
```

5. Share through that authenticated VFS URI.
6. Download and verify file integrity.

> 🔒 **Security Note:** Avoid logging authenticated VFS URIs. It is safer to print `vfs://127.0.0.1:<port>` and pass credentials through controlled internal code paths.

For embedded apps, an even better pattern is to keep VFS loopback-only and use random ports plus short-lived server lifetimes. Authentication is useful, but lifecycle isolation is just as important.

---

## 12. VFS and Hook integration

VFS works well by itself, but it becomes much more powerful when combined with Hook.

The VFS server can also receive Hook events from `ffl` through a local endpoint such as:

```text
POST http://127.0.0.1:<port>/events
```

This allows the same host-side server to act as both:

- a VFS data provider, and
- a Hook event/control handler.

In the Android implementation, the VFS server has an `onEvent` callback. The service attaches a handler that can respond to events such as:

- `/hook/server/endpoints/register`
- `/upload/tell`
- `/upload/sidecar/fetch`

This lets the Android app register native preview endpoints and provide upload sidecar data.

---

## 13. Preview endpoints: `/manifest`, `/thumb`, and file-by-hash

The basic VFS protocol only needs `/meta`, `/list`, `/stat`, `/open`, and `/file`.

Embedded apps may add extra endpoints for preview support.

The Android VFS implementation adds:

| Endpoint | Purpose |
|---|---|
| `GET /manifest` | Returns a manifest of files for folder or multi-file preview. |
| `GET /thumb?hash=...` | Returns a thumbnail for an image or video. |
| `GET /file?hash=...` | Returns a file by manifest hash instead of internal document ID. |

This is especially useful for mobile media sharing. Android already has native APIs for image and video thumbnails, so the app can generate better previews than a generic CLI process.

> 🖼️ **Practical example:** For image files, Android can use platform thumbnail loading. For video files, it can use media metadata APIs to extract a frame. The VFS server caches thumbnails in memory so repeated preview requests are fast.

The preview flow looks like this:

```text
ffl asks host to register routes
        │
        ▼
Host registers /manifest and /thumb
        │
        ▼
Receiver requests preview data
        │
        ▼
ffl routes the request to the host-side VFS/Hook server
        │
        ▼
Host uses native APIs to generate response
```

When E2EE is enabled, routes can be registered with encrypted responses where appropriate.

---

## 14. Upload sidecar flow

For upload mode, preview data may need to be prepared as sidecar data.

In the Android wrapper, the VFS event handler supports this flow:

### `/upload/tell`

When `ffl` asks for upload metadata, the Android side:

1. Receives the upload UID.
2. Starts thumbnail generation asynchronously.
3. Estimates sidecar size.
4. Returns the estimated sidecar size.

### `/upload/sidecar/fetch`

Later, when `ffl` asks for sidecar data, the Android side:

1. Waits for thumbnail generation to finish, up to a timeout.
2. Builds the sidecar payload.
3. Returns the manifest and thumbnail data.

This keeps large preview preparation out of the critical startup path while still allowing the uploaded share to include useful preview metadata.

> ⚙️ **Implementation Note:** Sidecar generation should be asynchronous. Start it early, report an estimated size, then finalize it when `ffl` requests the actual sidecar.

---

## 15. Implementation checklist

If you want to implement VFS in your own project, start with this checklist.

### Required

- [ ] Bind an HTTP server to `127.0.0.1`.
- [ ] Return a `vfs://127.0.0.1:<port>` client URI.
- [ ] Implement `GET /meta`.
- [ ] Implement `GET /list?id=...` for directories.
- [ ] Implement `GET /stat?id=...`.
- [ ] Implement `GET /open?id=...`.
- [ ] Implement `GET /file?id=...`.
- [ ] Support HTTP Range requests for `/file`.
- [ ] Stream file data in chunks.
- [ ] Stop the server when the transfer is done or cancelled.

### Recommended

- [ ] Use stable IDs instead of exposing raw paths.
- [ ] Sort directory entries deterministically.
- [ ] Use keep-alive to reduce connection overhead.
- [ ] Use random ports by default.
- [ ] Add authentication if the VFS server may handle sensitive data.
- [ ] Avoid logging secrets.
- [ ] Add integration tests that download and verify hashes.

### Optional advanced features

- [ ] Add `/manifest` for folder or multi-file previews.
- [ ] Add `/thumb` for native thumbnail generation.
- [ ] Add file-by-hash access for preview routes.
- [ ] Integrate with Hook endpoint registration.
- [ ] Add upload sidecar support.

---

## 16. Common mistakes

### Mistake 1: Treating `vfs://` as a public link

`vfs://127.0.0.1:<port>` is a local bridge. It is not the final receiver-facing link.

The receiver-facing link is created when `ffl` shares the VFS source through its normal sharing flow.

### Mistake 2: Binding to `0.0.0.0`

For most embedded use cases, this is unnecessary and unsafe. Bind to `127.0.0.1`.

### Mistake 3: Loading entire files into memory

Large files should be streamed. Always implement chunked copying and Range support.

### Mistake 4: Forgetting lifecycle cleanup

When the share is cancelled or the subprocess exits, stop the VFS server and close active sockets.

The Android implementation explicitly stops the server, closes client sockets, clears cached manifests, clears thumbnail cache, and shuts down worker executors.

### Mistake 5: Making the VFS server too smart too early

Start with the five core endpoints. Once basic file and folder sharing works, add previews, thumbnails, sidecars, and route registration.

> 🛠️ **Debugging Tip:** First verify `/meta`, then `/list`, then `/stat`, then `/open`, then `/file`. Most VFS bugs become much easier to isolate when tested in that order.

---

## 17. Testing your VFS implementation

A good VFS implementation should be tested end-to-end, not only endpoint-by-endpoint.

Recommended tests:

### Single file test

1. Start VFS for a file.
2. Share the `vfs://` URI.
3. Download the final share link.
4. Compare the downloaded file hash with the original.

### Folder test

1. Start VFS for a folder.
2. Share the `vfs://` URI.
3. Download the final result.
4. Verify that it is a ZIP.
5. Extract it.
6. Compare extracted file hashes.

### Authentication test

1. Start VFS with Basic Auth.
2. Ensure the plain printed URI does not contain the password.
3. Use an authenticated URI internally.
4. Share and verify download integrity.

### Range test

1. Request a partial range from `/file`.
2. Verify `206 Partial Content`.
3. Verify `Content-Range` and returned bytes.

### Lifecycle test

1. Start VFS.
2. Connect a client.
3. Stop the share.
4. Verify sockets and worker threads are closed.

---

## 18. Putting it all together

A complete embedded VFS integration usually looks like this:

```text
User selects files in your app
        │
        ▼
Your app receives paths, handles, or content:// URIs
        │
        ▼
Your app starts a loopback VFS server
        │
        ▼
Your app gets vfs://127.0.0.1:<port>
        │
        ▼
Your app starts ffl as a subprocess
        │
        ▼
ffl reads metadata and bytes through VFS
        │
        ▼
Hook events update your UI
        │
        ▼
User receives a normal ffl share link
```

For simple CLI usage, users never need to think about this.

For embedded applications, VFS is the layer that makes `ffl` portable across platforms with very different file access models.

---

## 19. Summary

VFS is a small but powerful bridge between platform-specific file access and the `ffl` transfer core.

It lets `ffl` remain simple:

```text
Read metadata. List directories. Open files. Stream bytes.
```

And it lets the host application remain in control:

```text
Resolve permissions. Open content URIs. Build virtual folders. Generate previews. Manage lifecycle.
```

> ✅ **Key takeaway:** VFS is not a replacement for normal file sharing. It is the adapter layer that makes normal file sharing work inside embedded environments where files are not always normal paths.
