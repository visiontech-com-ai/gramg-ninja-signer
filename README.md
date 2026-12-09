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
- **Never sees the PIN.** The token's own window (from the token maker's software) asks for the PIN; the helper
  asks Windows to sign and gets only the signature back.
- **Reads the certificate list read-only** (Windows store `CurrentUser\My`) to show which DSCs are on the PC.
- **Keeps a short local log**, `%LOCALAPPDATA%\GramGNinja\Signer\sign-log.txt`: time, file name, certificate
  SHA-256, XML SHA-256, result. No XML content, no PIN. Removed on uninstall.
- **Talks only to the GramG Ninja extension**, through Chrome's / Edge's native messaging. Only the extension IDs
  written into its host manifest at install can start it.

## Install and remove

- **Install:** double-click `GramGNinjaSigner.exe`, then press OK. It installs for the current Windows user only
  (no admin rights): `%LOCALAPPDATA%\GramGNinja\Signer`, the Chrome and Edge native-messaging registration under
  `HKEY_CURRENT_USER`, and an entry in Settings → Apps.
- **Remove:** Settings → Apps → GramG Ninja Signer → Uninstall, or `GramGNinjaSigner.exe uninstall`.
- Command line: `GramGNinjaSigner.exe install [/quiet] [extra-extension-id …]`, `GramGNinjaSigner.exe uninstall [/quiet]`.

## Messages (native messaging: 4-byte length + UTF-8 JSON)

```
{"id":1,"cmd":"hello"}
  -> {"id":1,"ok":true,"ver":"1.1.1","certs":[{"sha256","cn","issuer","from","to","key"}]}
{"id":2,"cmd":"sign","cert":"<base64 DER>","xml":"<base64 FTO XML>","name":"<file name>"}
  -> {"id":2,"ok":true,"signed":"<base64 signed XML>","digest":"<DigestValue>","ms":123}
  -> {"id":2,"ok":false,"error":"<code>","msg":"…"}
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

This project uses the SignPath Foundation for code signing: free code signing provided by
[SignPath.io](https://about.signpath.io/), certificate by [SignPath Foundation](https://signpath.org/). Signed
releases are built only by GitHub Actions from a version tag. Until the project's application is approved, releases
are unsigned. See [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md).

## Licence

The code is under the MIT licence ([LICENSE](LICENSE)). The GramG Ninja name and logo (`src/gramg-ninja.ico`) are
VisionTech's and are not covered by that licence.
