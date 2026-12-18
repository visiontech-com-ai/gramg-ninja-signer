# GramG Ninja Signer

A small Windows helper that puts a user's DSC (digital signature certificate) signature on an FTO XML file for the
GramG Ninja browser extension (Chrome or Edge). It does the job the old Java signing applet did, without Java.

GramG Ninja is an independent tool by VisionTech. It is not made, approved or endorsed by any government department
or by NIC.

## What it does, and what it never does

- **Only signs.** The extension gives it one FTO XML file and the certificate the user picked; it returns the signed
  XML. The extension itself fetches the file from the portal and posts the signed file back.
- **No network code.** The helper never opens a network connection. Read `src/GramGNinjaSigner.cs`: there is no
  HTTP, socket or DNS code in it.
- **The PIN stays in memory, once.** The user types the token PIN either into the token's own window (from the token
  maker's software), which the helper never sees, or (from 1.2.0) into the GramG Ninja panel's PIN box. A panel PIN
  reaches the helper by the `pin` message and is held in memory only: never written to disk, never logged, never sent
  back. It is kept for 10 minutes at most and wiped at the end of the next signing, whatever the result. A wrong PIN
  is tried once only, so the token's lock count moves by one. If the token's software does not take a PIN this way,
  its own window asks as before.
- **Reads the certificate list read-only** (Windows store `CurrentUser\My`) to show which DSCs are on the PC, and
  (from 1.2.2) checks without any prompt whether each DSC token is plugged in, so the extension can show the
  certificate holder's name or "No token available".
- **Keeps a short local log**, `%LOCALAPPDATA%\GramGNinja\Signer\sign-log.txt`: time, file name, certificate
  SHA-256, XML SHA-256, result, and where the PIN came from (panel or token window). No XML content, no PIN.
  Removed on uninstall.
- **Talks only to the GramG Ninja extension**, through Chrome's / Edge's native messaging. Only the extension IDs
  written into its host manifest at install can start it.

## Install and remove

- **Install:** double-click `GramGNinjaSigner.exe`, then press OK. It installs for the current Windows user only
  (no admin rights): `%LOCALAPPDATA%\GramGNinja\Signer`, the Chrome and Edge native-messaging registration under
  `HKEY_CURRENT_USER`, and an entry in Settings → Apps. Installing a newer version over an older one keeps every
  extension ID the older one allowed.
- **Remove:** Settings → Apps → GramG Ninja Signer → Uninstall, or `GramGNinjaSigner.exe uninstall`.
- Command line: `GramGNinjaSigner.exe install [/quiet] [extra-extension-id …]`, `GramGNinjaSigner.exe uninstall [/quiet]`.

## Messages (native messaging: 4-byte length + UTF-8 JSON)

```
{"id":1,"cmd":"hello"}
  -> {"id":1,"ok":true,"ver":"1.2.2","certs":[{"sha256","cn","issuer","from","to","key","tok"[,"prov","here"]}],
      "tokIn":true,"pinIn":true,"pin":"none|held|open"}
     tok: the key is on a DSC token · prov: the token's software · here: plugged in (true / false / null = unknown)
{"id":2,"cmd":"pin","pin":"<the PIN>"}
  -> {"id":2,"ok":true,"pin":"held"}      ("open": a token key is already open, nothing kept; "pin":"" forgets it)
{"id":3,"cmd":"sign","cert":"<base64 DER>","xml":"<base64 FTO XML>","name":"<file name>"}
  -> {"id":3,"ok":true,"signed":"<base64 signed XML>","digest":"<DigestValue>","ms":123}
  -> {"id":3,"ok":false,"error":"<code>","msg":"…"}      (badpin: the token refused the PIN · pinlocked: PIN blocked)
```

Signature: enveloped XMLDSig, C14N 1.0, RSA-SHA256, SHA-256 digest, KeyInfo with the X.509 certificate and the RSA
key value. Every new signature is verified again with .NET's `SignedXml` before it is returned.

## Build

`build.bat` builds `GramGNinjaSigner.exe` with the C# compiler that ships with Windows' .NET Framework 4.x (no SDK,
no packages). Runs on Windows 7 or later with .NET Framework 4.6.2 or later. GitHub Actions builds every commit with
the same file (`.github/workflows/build.yml`).

## Download

From this repository's [Releases](https://github.com/visiontech-com-ai/gramg-ninja-signer/releases) page.

## Code signing

Releases are not code-signed yet, so Windows and Chrome may warn when you download or open the exe. Each release
lists the SHA-256 of its exe, built by GitHub Actions from that release's tag; you can also build it yourself with
`build.bat`. See [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md).

## Licence

The code is under the MIT licence ([LICENSE](LICENSE)). The GramG Ninja name and logo (`src/gramg-ninja.ico`) are
VisionTech's and are not covered by that licence.
