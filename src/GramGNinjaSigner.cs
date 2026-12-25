/* GramG Ninja Signer — a small Windows helper that puts the user's DSC signature on an FTO XML for the
   GramG Ninja extension, the way the portal's Java applet (com.mgnrega.applets.CardReaderCN) did in old browsers.

   It ONLY signs. It never opens the network: the extension fetches the FTO XML from the portal and posts the
   signed XML back itself. The token PIN is typed by the user: into the token's own (PROXKey / CSP) window, or (1.2.0, owner
   10 Dec 2026) into the GramG Ninja panel's PIN box, an extension page in its own frame that the portal page cannot read.
   That PIN comes here by the "pin" message, is held in memory only (never written, never logged, never sent back), for
   10 minutes at most, and lives only until the next sign: used when that sign opens the token key, and wiped at its end
   whatever the result (also when it was not needed: the key already open, or the DSC not found). A wrong PIN stops at the first try (badpin) — nothing tries it again, so the token's lock count moves by one.
   If the token's software does not take a PIN this way, its own window asks as before.

   Chrome talks to it by native messaging (4-byte length + UTF-8 JSON on stdin/stdout). Messages:
     {"id":1,"cmd":"hello"}
        -> {"id":1,"ok":true,"ver":"1.2.2","certs":[{"sha256","cn","issuer","from","to","key","tok"[,"prov","here"]}],"tokIn":true,"pinIn":true,"pin":"none|held|open"}   (no PIN asked; 1.2.2: tok = on a DSC token, here = plugged in true/false/null)
     {"id":2,"cmd":"pin","pin":"<the PIN>"}   (1.2.0)
        -> {"id":2,"ok":true,"pin":"held"}  held for the next key opening · "open": a token key is already open, nothing kept
        -> {"id":2,"ok":false,"error":"badmsg"}  empty or over 32 characters · {"cmd":"pin","pin":""} forgets a held PIN
     {"id":2,"cmd":"sign","cert":"<base64 DER of the enrolled certificate>","xml":"<base64 of the FTO XML file>","name":"<file name>"}
        -> {"id":2,"ok":true,"signed":"<base64 of the signed XML, UTF-8>","digest":"<DigestValue>","ms":123}
        -> {"id":2,"ok":false,"error":"code","msg":"…"}
   Error codes: notfound (the enrolled DSC is not in this PC's certificate store — token not plugged in?),
   expired, notyet, nokey, notrsa, badxml, nsxml, badcert, cancelled (PIN window closed), signfail, verifyfail, badmsg,
   badpin (the PIN was refused by the token), pinlocked (the token's PIN is blocked: too many wrong tries).
   nsxml: the FTO file declares XML namespaces. The applet parses without namespaces, and on such a file it makes a
   different digest from a correct signer (tools/test-ftosign.js shows its signature is then invalid), so what the
   portal expects there is unknown: refused rather than guessed.

   Signature layout = the applet's (Apache XML Security, read from the jar on 7 Dec 2026): enveloped
   <Signature xmlns="http://www.w3.org/2000/09/xmldsig#"> appended to the root, C14N 1.0 (no comments),
   RSA-SHA256, Reference URI="" with enveloped-signature + C14N transforms, SHA-256 digest,
   KeyInfo = X509Data/X509Certificate then KeyValue/RSAKeyValue. Serialised as UTF-8 with
   <?xml version="1.0" encoding="UTF-8" standalone="no"?>. The new signature is checked again by .NET's own SignedXml
   on the re-read output before it is returned (the applet's "local verification"). An earlier signer's signature in
   the file is kept and signed over, as the applet does; it no longer verifies on its own after that (any enveloped
   signature over the whole document is broken by a later one), so only the new one is checked.

   Each sign is noted in %LOCALAPPDATA%\GramGNinja\Signer\sign-log.txt (time, file name, certificate SHA-256,
   XML SHA-256, result, and for the first sign of a run where the PIN came from: panel / window) — no XML content, no PIN.

   Install: double-click GramGNinjaSigner.exe, or  GramGNinjaSigner.exe install [/quiet] [extra-extension-id …]   (this user
   only; also listed in Settings → Apps, with the GramG Ninja logo). Remove: Settings → Apps, or  GramGNinjaSigner.exe uninstall [/quiet]
   Task Manager shows it as "GramG Ninja Signer" while Chrome uses it (first sign or ↻ Check until 15 min idle).
   Test-only command line (tools/test-ftosign.js):  GramGNinjaSigner.exe test-sign <in.xml> <key.p12> <password> <out.xml> [<pin>]
   (with <pin>: the panel-PIN path on that key; a software key takes no PIN, so it must fall back and still sign)
   and (tools/test-signer-pin.js, 1.2.1):  GramGNinjaSigner.exe test-csp <in.xml> <thumbprint> <out.xml> [<pin> | -]   (the CSP way)

   Build: build.bat (the C# compiler that comes with .NET Framework 4.x; runs on .NET Framework 4.6.2 or later). */
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Web.Script.Serialization;
using System.Xml;

[assembly: System.Reflection.AssemblyTitle("GramG Ninja Signer")]          // Task Manager and file Properties show this
[assembly: System.Reflection.AssemblyDescription("GramG Ninja Signer: DSC signature on FTOs for GramG Ninja")]
[assembly: System.Reflection.AssemblyCopyright("© VisionTech")]
[assembly: System.Reflection.AssemblyProduct("GramG Ninja")]
[assembly: System.Reflection.AssemblyCompany("VisionTech")]
[assembly: System.Reflection.AssemblyVersion("1.2.2.0")]
[assembly: System.Reflection.AssemblyFileVersion("1.2.2.0")]
[assembly: System.Reflection.AssemblyInformationalVersion("1.2.2")]

namespace GramGNinja.SignerApp
{
    public class SignError : Exception
    {
        public readonly string Code;
        public SignError(string code, string msg) : base(msg) { Code = code; }
    }

    public static class Signer
    {
        public const string VER = "1.2.2";   // = the assembly version above; the extension asks for at least its FS_MIN
        const string DSIG = "http://www.w3.org/2000/09/xmldsig#";
        const string C14N = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
        const string ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
        const string SHA256URI = "http://www.w3.org/2001/04/xmlenc#sha256";
        const string RSASHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
        const string DECL = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"no\"?>";

        const int MAX_DEPTH = 64;   // an FTO nests a handful of levels; many thousands end this program when the file is read whole

        /* Parse like the applet: no DTD (refused), no external entities, whitespace kept. */
        public static XmlDocument Load(byte[] xml)
        {
            XmlDocument doc = new XmlDocument();
            doc.PreserveWhitespace = true;
            doc.XmlResolver = null;
            XmlReaderSettings rs = new XmlReaderSettings();
            rs.DtdProcessing = DtdProcessing.Prohibit;
            rs.XmlResolver = null;
            rs.IgnoreWhitespace = false;
            try
            {
                using (XmlReader r = XmlReader.Create(new MemoryStream(xml), rs))
                    while (r.Read())
                        if (r.Depth > MAX_DEPTH) throw new SignError("badxml", "This is not an FTO file: nested too deep.");
                using (XmlReader r = XmlReader.Create(new MemoryStream(xml), rs)) doc.Load(r);
            }
            catch (XmlException e) { throw new SignError("badxml", "The FTO file is not valid XML: " + e.Message); }
            if (doc.DocumentElement == null) throw new SignError("badxml", "The FTO file is empty.");
            return doc;
        }

        static byte[] Sha256(byte[] b) { using (SHA256 h = SHA256.Create()) return h.ComputeHash(b); }
        static byte[] Sha256(Stream s) { using (SHA256 h = SHA256.Create()) return h.ComputeHash(s); }
        public static string Hex(byte[] b) { return BitConverter.ToString(b).Replace("-", ""); }

        /* Apache XML Security writes base64 in 76-character lines, each followed by \n, with \n before the first
           (Base64.encode + XMLUtils "addReturnBeforeChild"); mirrored so the output looks like the applet's. */
        static string B64Lines(byte[] b)
        {
            string s = Convert.ToBase64String(b);
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < s.Length; i += 76)
            {
                if (i > 0) sb.Append('\n');
                sb.Append(s, i, Math.Min(76, s.Length - i));
            }
            return sb.ToString();
        }

        /* Signs the document and returns the signed XML (UTF-8 bytes). signHash gets the SHA-256 of the
           canonical SignedInfo and returns the PKCS#1 v1.5 RSA signature. */
        public static byte[] Sign(byte[] xml, X509Certificate2 cert, Func<byte[], byte[]> signHash, out string digestB64)
        {
            XmlDocument doc = Load(xml);
            NoNamespaces(doc.DocumentElement);
            RSA pub = cert.GetRSAPublicKey();
            if (pub == null) throw new SignError("notrsa", "The DSC does not carry an RSA key.");
            RSAParameters rp = pub.ExportParameters(false);

            // 1. digest: enveloped-signature + C14N over the whole document. The new Signature is not in the
            //    document yet, so this is exactly what the enveloped transform leaves (an earlier signer's
            //    Signature, if any, stays in — the transform removes only the signature being made).
            XmlDsigC14NTransform c14 = new XmlDsigC14NTransform(false);
            c14.LoadInput(doc);
            byte[] digest = Sha256((Stream)c14.GetOutput(typeof(Stream)));
            digestB64 = Convert.ToBase64String(digest);

            // 2. the Signature element, in the applet's (Apache) shape, with its line breaks
            XmlElement sig = El(doc, "Signature");
            XmlElement si = El(doc, "SignedInfo");
            XmlElement cm = El(doc, "CanonicalizationMethod"); cm.SetAttribute("Algorithm", C14N);
            XmlElement sm = El(doc, "SignatureMethod"); sm.SetAttribute("Algorithm", RSASHA256);
            XmlElement rf = El(doc, "Reference"); rf.SetAttribute("URI", "");
            XmlElement tf = El(doc, "Transforms");
            XmlElement t1 = El(doc, "Transform"); t1.SetAttribute("Algorithm", ENVELOPED);
            XmlElement t2 = El(doc, "Transform"); t2.SetAttribute("Algorithm", C14N);
            XmlElement dm = El(doc, "DigestMethod"); dm.SetAttribute("Algorithm", SHA256URI);
            XmlElement dv = El(doc, "DigestValue"); dv.InnerText = digestB64;
            Add(tf, t1, t2);
            Add(rf, tf, dm, dv);
            Add(si, cm, sm, rf);
            XmlElement sv = El(doc, "SignatureValue");
            XmlElement ki = El(doc, "KeyInfo");
            XmlElement xd = El(doc, "X509Data");
            XmlElement xc = El(doc, "X509Certificate"); xc.InnerText = "\n" + B64Lines(cert.RawData) + "\n";
            Add(xd, xc);
            XmlElement kv = El(doc, "KeyValue");
            XmlElement rk = El(doc, "RSAKeyValue");
            XmlElement mo = El(doc, "Modulus"); mo.InnerText = "\n" + B64Lines(rp.Modulus) + "\n";
            XmlElement ex = El(doc, "Exponent"); ex.InnerText = Convert.ToBase64String(rp.Exponent);
            Add(rk, mo, ex);
            Add(kv, rk);
            Add(ki, xd, kv);
            Add(sig, si, sv, ki);
            doc.DocumentElement.AppendChild(sig);

            // 3. sign the canonical SignedInfo (C14N 1.0 of the element with the namespaces it inherits)
            byte[] siHash = Sha256(CanonSubtree(si));
            byte[] value = signHash(siHash);
            if (!pub.VerifyHash(siHash, value, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
                throw new SignError("signfail", "The token returned a signature that does not match the DSC.");
            sv.InnerText = "\n" + B64Lines(value) + "\n";

            // 4. serialise like the applet's Transformer, then re-read and check every signature in it
            byte[] outBytes = Serialise(doc);
            Verify(outBytes, cert);
            return outBytes;
        }

        /* Refuses namespace declarations outside earlier signers' <Signature> elements (see nsxml above). */
        static void NoNamespaces(XmlElement e)
        {
            if (e.LocalName == "Signature" && e.NamespaceURI == DSIG) return;
            bool bad = e.NamespaceURI.Length > 0 || e.Prefix.Length > 0;
            foreach (XmlAttribute a in e.Attributes)
                if (a.Name == "xmlns" || a.Name.StartsWith("xmlns:") || a.Prefix.Length > 0) bad = true;
            if (bad) throw new SignError("nsxml", "This FTO file uses XML namespaces; the signer is not checked on that form. Nothing was signed.");
            foreach (XmlNode k in e.ChildNodes)
                if (k.NodeType == XmlNodeType.Element) NoNamespaces((XmlElement)k);
        }

        static XmlElement El(XmlDocument d, string name)
        {
            XmlElement e = d.CreateElement(name, DSIG);
            if (name == "Signature") e.SetAttribute("xmlns", DSIG);
            return e;
        }

        /* children separated by "\n" like Apache XML Security: <a>\n<b/>\n<c/>\n</a> */
        static void Add(XmlElement parent, params XmlElement[] kids)
        {
            parent.AppendChild(parent.OwnerDocument.CreateTextNode("\n"));
            foreach (XmlElement k in kids)
            {
                parent.AppendChild(k);
                parent.AppendChild(parent.OwnerDocument.CreateTextNode("\n"));
            }
        }

        /* C14N 1.0 of one element as a document subset: copy it into its own document and carry over the
           namespace declarations (and xml:* attributes) in scope from its ancestors, as inclusive C14N renders them. */
        static byte[] CanonSubtree(XmlElement e)
        {
            XmlDocument d = new XmlDocument();
            d.PreserveWhitespace = true;
            using (XmlReader r = XmlReader.Create(new StringReader(e.OuterXml), new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null }))
                d.Load(r);
            XmlElement root = d.DocumentElement;
            for (XmlNode a = e.ParentNode; a != null && a.NodeType == XmlNodeType.Element; a = a.ParentNode)
            {
                foreach (XmlAttribute at in a.Attributes)
                {
                    bool ns = at.Name == "xmlns" || at.Name.StartsWith("xmlns:");
                    bool xmlAttr = at.Name.StartsWith("xml:");
                    if (!ns && !xmlAttr) continue;
                    if (at.Name == "xmlns") continue;                     // the element's own default namespace is already declared
                    if (root.HasAttribute(at.Name)) continue;            // a nearer declaration wins
                    if (xmlAttr) root.SetAttribute(at.LocalName, "http://www.w3.org/XML/1998/namespace", at.Value);
                    else root.SetAttribute(at.Name, at.Value);
                }
            }
            XmlDsigC14NTransform c = new XmlDsigC14NTransform(false);
            c.LoadInput(d);
            using (MemoryStream ms = new MemoryStream())
            {
                ((Stream)c.GetOutput(typeof(Stream))).CopyTo(ms);
                return ms.ToArray();
            }
        }

        static byte[] Serialise(XmlDocument doc)
        {
            foreach (XmlNode n in doc.ChildNodes)
                if (n.NodeType == XmlNodeType.XmlDeclaration) { doc.RemoveChild(n); break; }
            XmlWriterSettings ws = new XmlWriterSettings();
            ws.Encoding = new UTF8Encoding(false);
            ws.OmitXmlDeclaration = true;
            ws.Indent = false;
            ws.NewLineHandling = NewLineHandling.Entitize;
            using (MemoryStream ms = new MemoryStream())
            {
                byte[] decl = Encoding.UTF8.GetBytes(DECL);
                ms.Write(decl, 0, decl.Length);
                using (XmlWriter w = XmlWriter.Create(ms, ws)) doc.Save(w);
                return ms.ToArray();
            }
        }

        /* The last Signature in the output (the new one, under the root) must verify and carry this certificate. */
        public static int Verify(byte[] signedXml, X509Certificate2 cert)
        {
            XmlDocument doc = Load(signedXml);
            XmlNodeList sigs = doc.GetElementsByTagName("Signature", DSIG);
            if (sigs.Count == 0) throw new SignError("verifyfail", "No signature in the signed file.");
            XmlElement last = (XmlElement)sigs[sigs.Count - 1];
            if (last.ParentNode != doc.DocumentElement) throw new SignError("verifyfail", "The new signature is not under the root.");
            SignedXml sx = new SignedXml(doc);
            sx.LoadXml(last);
            X509Certificate2 inside = null;
            foreach (KeyInfoClause c in sx.KeyInfo)
            {
                KeyInfoX509Data x = c as KeyInfoX509Data;
                if (x != null && x.Certificates != null && x.Certificates.Count > 0) { inside = (X509Certificate2)x.Certificates[0]; break; }
            }
            if (inside == null || !Same(inside.RawData, cert.RawData)) throw new SignError("verifyfail", "The new signature carries another certificate.");
            if (!sx.CheckSignature(cert, true)) throw new SignError("verifyfail", "The new signature does not verify.");
            return sigs.Count;
        }

        public static bool Same(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int d = 0;
            for (int i = 0; i < a.Length; i++) d |= a[i] ^ b[i];
            return d == 0;
        }

        public static string Cn(X509Certificate2 c) { return c.GetNameInfo(X509NameType.SimpleName, false); }
    }

    /* The panel's PIN (1.2.0): memory only, 10 minutes at most, used once, wiped. */
    public static class Pin
    {
        static char[] held;
        static readonly Stopwatch since = new Stopwatch();
        const long TTL_MS = 10 * 60 * 1000;
        public static void Hold(char[] p) { Forget(); held = p; since.Restart(); }
        public static bool Held() { if (held != null && since.ElapsedMilliseconds > TTL_MS) Forget(); return held != null; }
        public static void Forget() { if (held != null) Array.Clear(held, 0, held.Length); held = null; since.Reset(); }
        // hands the held PIN over (the caller wipes it) and keeps nothing
        public static char[] Take() { if (!Held()) return null; char[] p = held; held = null; since.Reset(); return p; }
        /* Blanks a text in place: .NET keeps it in memory until it is collected, maybe long after. Only for texts made from a
           message, never for one written in this program (those are shared). */
        public static void Wipe(string s)
        {
            if (string.IsNullOrEmpty(s)) return;
            System.Runtime.InteropServices.GCHandle h = System.Runtime.InteropServices.GCHandle.Alloc(s, System.Runtime.InteropServices.GCHandleType.Pinned);
            try { System.Runtime.InteropServices.Marshal.Copy(new char[s.Length], 0, h.AddrOfPinnedObject(), s.Length); }
            finally { h.Free(); }
        }

        [System.Runtime.InteropServices.DllImport("ncrypt.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        static extern int NCryptSetProperty(Microsoft.Win32.SafeHandles.SafeNCryptHandle hObject, string pszProperty, byte[] pbInput, int cbInput, int dwFlags);
        const string NCRYPT_PIN_PROPERTY = "SmartCardPin";
        // "this key takes no PIN this way" (seen 10 Dec 2026: a software key answers E_INVALIDARG): the token window asks instead
        static readonly int[] NOT_TAKEN = { unchecked((int)0x80090029) /* NTE_NOT_SUPPORTED */, unchecked((int)0x80090026) /* NTE_BAD_PROPERTY */,
            unchecked((int)0x80070057) /* E_INVALIDARG */, unchecked((int)0x80090027) /* NTE_INVALID_PARAMETER */, unchecked((int)0x80090020) /* NTE_FAIL */ };

        /* Gives the PIN to the key, so the token does not open its own window. CNG keys (what .NET Framework's
           GetRSAPrivateKey returns): the NCRYPT_PIN_PROPERTY of the key handle. CSP keys: the same container opened again
           with the PIN as its key password (PP_SIGNATURE_PIN / PP_KEYEXCHANGE_PIN). A provider that does not take a PIN this
           way (a software key, some token software) is left as it was: its own window asks. how = "panel" or
           "panel, not taken". A refused PIN throws, for Code() to read. Every copy of the PIN made here is wiped. */
        public static RSA Apply(RSA k, char[] pin, out string how)
        {
            how = "panel";
            RSACng cng = k as RSACng;
            if (cng != null)
            {
                byte[] b = new byte[(pin.Length + 1) * 2];                       // UTF-16LE with the closing NUL
                try
                {
                    Encoding.Unicode.GetBytes(pin, 0, pin.Length, b, 0);
                    int st;
                    using (Microsoft.Win32.SafeHandles.SafeNCryptKeyHandle h = cng.Key.Handle) st = NCryptSetProperty(h, NCRYPT_PIN_PROPERTY, b, b.Length, 0);
                    if (st == 0) return k;
                    if (Array.IndexOf(NOT_TAKEN, st) >= 0) { how = "panel, not taken (0x" + st.ToString("X8") + ")"; return k; }
                    throw new CryptographicException(st);
                }
                finally { Array.Clear(b, 0, b.Length); }
            }
            RSACryptoServiceProvider csp = k as RSACryptoServiceProvider;
            if (csp == null) { how = "panel, not taken"; return k; }
            CspKeyContainerInfo ci = csp.CspKeyContainerInfo;
            System.Security.SecureString ss = new System.Security.SecureString();
            foreach (char c in pin) ss.AppendChar(c);
            ss.MakeReadOnly();
            CspParameters cp = new CspParameters(ci.ProviderType, ci.ProviderName, ci.KeyContainerName);
            cp.KeyNumber = (int)ci.KeyNumber;
            cp.Flags = CspProviderFlags.UseExistingKey | (ci.MachineKeyStore ? CspProviderFlags.UseMachineKeyStore : 0);
            cp.KeyPassword = ss;
            try { RSACryptoServiceProvider n = new RSACryptoServiceProvider(cp); csp.Dispose(); return n; }
            finally { ss.Dispose(); }
        }

        /* "badpin" / "pinlocked" / null from a token error: SCARD_W_WRONG_CHV 0x8010006B, SCARD_W_CHV_BLOCKED 0x8010006C,
           or a token message that says so (vendor CSPs word it their own way). */
        public static string Code(int hr, string msg)
        {
            if (hr == unchecked((int)0x8010006C)) return "pinlocked";
            if (hr == unchecked((int)0x8010006B)) return "badpin";
            string m = (msg ?? "").ToLowerInvariant();
            if (m.IndexOf("pin") >= 0 && (m.IndexOf("blocked") >= 0 || m.IndexOf("locked") >= 0)) return "pinlocked";
            if ((m.IndexOf("pin") >= 0 || m.IndexOf("password") >= 0) && (m.IndexOf("wrong") >= 0 || m.IndexOf("incorrect") >= 0 || m.IndexOf("invalid") >= 0)) return "badpin";
            return null;
        }
    }

    /* 1.2.1: a DSC whose key lives in an old-style token CSP (CERT_KEY_PROV_INFO type ≠ 0; PC2's HyperPKI HYP2003 CSP India
       v3.3, live 15 Dec 2026). .NET Framework hands such a key over as RSACng through Windows' CNG-to-CSP bridge: the bridge
       says yes to the SmartCardPin property but never gives it to the CSP, so the token window asked although the panel's
       PIN had been "taken". Here the CSP gets the PIN itself: the key's container opened silently (CRYPT_SILENT, so the CSP
       cannot open its window before it has the PIN), then PP_KEYEXCHANGE_PIN / PP_SIGNATURE_PIN as the key's KeySpec says
       (the other one if the CSP does not know the first), and the signing done on that same handle with an SHA-256 hash.
       Whatever this CSP cannot do (no silent opening, no PIN parameter, no SHA-256) falls back to the old way: RSACng, and
       the token window asks as before. A refused PIN throws, for Pin.Code() to read. */
    public sealed class CspKey : RSA
    {
        [System.Runtime.InteropServices.DllImport("crypt32.dll", SetLastError = true)]
        static extern bool CertGetCertificateContextProperty(IntPtr ctx, int id, IntPtr data, ref int cb);
        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        struct KEY_PROV_INFO { public string Container; public string Provider; public int ProvType; public int Flags; public int cParam; public IntPtr rgParam; public int KeySpec; }
        [System.Runtime.InteropServices.DllImport("advapi32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode, EntryPoint = "CryptAcquireContextW")]
        static extern bool CryptAcquireContext(out IntPtr h, string container, string provider, int type, int flags);
        [System.Runtime.InteropServices.DllImport("advapi32.dll", SetLastError = true)]
        static extern bool CryptReleaseContext(IntPtr h, int flags);
        [System.Runtime.InteropServices.DllImport("advapi32.dll", SetLastError = true)]
        static extern bool CryptSetProvParam(IntPtr h, int param, byte[] data, int flags);
        [System.Runtime.InteropServices.DllImport("advapi32.dll", SetLastError = true)]
        static extern bool CryptCreateHash(IntPtr h, int alg, IntPtr key, int flags, out IntPtr hash);
        [System.Runtime.InteropServices.DllImport("advapi32.dll", SetLastError = true)]
        static extern bool CryptSetHashParam(IntPtr hash, int param, byte[] data, int flags);
        [System.Runtime.InteropServices.DllImport("advapi32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode, EntryPoint = "CryptSignHashW")]
        static extern bool CryptSignHash(IntPtr hash, int keySpec, string desc, int flags, byte[] sig, ref int len);
        [System.Runtime.InteropServices.DllImport("advapi32.dll", SetLastError = true)]
        static extern bool CryptDestroyHash(IntPtr hash);

        const int CRYPT_SILENT = 0x40, CRYPT_MACHINE_KEYSET = 0x20, PP_KEYEXCHANGE_PIN = 32, PP_SIGNATURE_PIN = 33, AT_KEYEXCHANGE = 1;
        const int CALG_SHA_256 = 0x800C, HP_HASHVAL = 2;
        // "this CSP does not do that" (rather than "wrong PIN"): the old way then
        static readonly int[] NOT_DONE = { unchecked((int)0x80090008) /* NTE_BAD_ALGID */, unchecked((int)0x80090009) /* NTE_BAD_FLAGS */,
            unchecked((int)0x8009000A) /* NTE_BAD_TYPE */, unchecked((int)0x80090029) /* NTE_NOT_SUPPORTED */, unchecked((int)0x80070057) /* E_INVALIDARG */,
            unchecked((int)0x80090022) /* NTE_SILENT_CONTEXT */, unchecked((int)0x80090020) /* NTE_FAIL */, unchecked((int)0x80090027) /* NTE_INVALID_PARAMETER */ };
        static bool NotDone(int hr) { return Array.IndexOf(NOT_DONE, hr) >= 0; }
        // the last error as an HRESULT: CryptoAPI leaves NTE_* / SCARD_* (already HRESULTs), Windows its plain codes (ERROR_CANCELLED 1223 → 0x800704C7)
        static int Hr(int e) { return e < 0 ? e : e == 0 ? unchecked((int)0x80004005) : unchecked((int)(0x80070000u | (uint)(e & 0xFFFF))); }
        static int LastHr() { return Hr(System.Runtime.InteropServices.Marshal.GetLastWin32Error()); }

        IntPtr prov; readonly int spec; readonly RSA pub;
        public readonly string Provider;
        CspKey(IntPtr p, int keySpec, RSA publicKey, string provider) { prov = p; spec = keySpec; pub = publicKey; Provider = provider; KeySizeValue = publicKey.KeySize; LegalKeySizesValue = new[] { new KeySizes(publicKey.KeySize, publicKey.KeySize, 0) }; }

        static bool Info(X509Certificate2 c, out KEY_PROV_INFO i)
        {
            i = default(KEY_PROV_INFO); int cb = 0;
            if (!CertGetCertificateContextProperty(c.Handle, 2 /* CERT_KEY_PROV_INFO_PROP_ID */, IntPtr.Zero, ref cb) || cb <= 0) return false;
            IntPtr b = System.Runtime.InteropServices.Marshal.AllocHGlobal(cb);
            try
            {
                if (!CertGetCertificateContextProperty(c.Handle, 2, b, ref cb)) return false;
                i = (KEY_PROV_INFO)System.Runtime.InteropServices.Marshal.PtrToStructure(b, typeof(KEY_PROV_INFO));
                return true;
            }
            finally { System.Runtime.InteropServices.Marshal.FreeHGlobal(b); }
        }

        /* The key of a CSP certificate, opened with the PIN given to the CSP (pin null: no PIN step — the test command only).
           null = this CSP cannot take it this way (why says what); throws CryptographicException when the PIN is refused. */
        public static CspKey Open(X509Certificate2 c, char[] pin, out string why)
        {
            why = ""; KEY_PROV_INFO i;
            if (!Info(c, out i) || i.ProvType == 0) { why = "not a CSP key"; return null; }
            IntPtr h;
            if (!CryptAcquireContext(out h, i.Container, i.Provider, i.ProvType, CRYPT_SILENT | (i.Flags & CRYPT_MACHINE_KEYSET)))
            { why = "no silent opening (0x" + LastHr().ToString("X8") + ")"; return null; }
            bool keep = false;
            try
            {
                if (pin != null)
                {
                    byte[] b = new byte[Encoding.Default.GetByteCount(pin) + 1];     // the CSP's PIN parameter: an ANSI string with its NUL
                    try
                    {
                        Encoding.Default.GetBytes(pin, 0, pin.Length, b, 0);
                        int first = i.KeySpec == AT_KEYEXCHANGE ? PP_KEYEXCHANGE_PIN : PP_SIGNATURE_PIN, second = first == PP_KEYEXCHANGE_PIN ? PP_SIGNATURE_PIN : PP_KEYEXCHANGE_PIN;
                        if (!CryptSetProvParam(h, first, b, 0))
                        {
                            int e = LastHr();
                            if (!NotDone(e)) throw new CryptographicException(e);
                            if (!CryptSetProvParam(h, second, b, 0))
                            {
                                int e2 = LastHr();
                                if (!NotDone(e2)) throw new CryptographicException(e2);
                                why = "no PIN parameter (0x" + e.ToString("X8") + ")"; return null;
                            }
                        }
                    }
                    finally { Array.Clear(b, 0, b.Length); }
                }
                // SHA-256 on this CSP? (an old PROV_RSA_FULL CSP may not have it): asked now, before anything is signed
                IntPtr t;
                if (!CryptCreateHash(h, CALG_SHA_256, IntPtr.Zero, 0, out t)) { why = "no SHA-256 (0x" + LastHr().ToString("X8") + ")"; return null; }
                CryptDestroyHash(t);
                keep = true;
                return new CspKey(h, i.KeySpec, c.GetRSAPublicKey(), i.Provider);
            }
            finally { if (!keep) CryptReleaseContext(h, 0); }
        }

        /* ---- Signer 1.2.2 (owner, 18 Dec 2026): the panel names the DSC token's holder, "No token available" when none.
           A DSC token = a key kept by a token's own provider (HyperPKI, PROXKey, ePass…) or Windows' smart-card ones;
           keys kept by Windows itself (software, TPM, Windows Hello: Teams, device and website certificates) are not.
           Plugged in or not: Windows keeps a token's certificate after the token is pulled out, so the key's container is
           opened silently (no PIN, no window). Only the answers that mean "not there" count as pulled out; anything else
           (a CSP that will not open silently, a slow token) is "not checked" (null), never a false "pulled out". ---- */
        public static string TokenProvider(X509Certificate2 c)
        {
            KEY_PROV_INFO i;
            if (c == null || !c.HasPrivateKey || !Info(c, out i)) return null;
            return IsTokenProvider(i.Provider) ? i.Provider : null;
        }
        public static bool IsTokenProvider(string p)
        {
            if (string.IsNullOrEmpty(p)) return false;
            return !p.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase) || p.IndexOf("Smart Card", StringComparison.OrdinalIgnoreCase) >= 0;
        }
        static readonly int[] GONE = { unchecked((int)0x8010000C) /* SCARD_E_NO_SMARTCARD */, unchecked((int)0x80100069) /* SCARD_W_REMOVED_CARD */,
            unchecked((int)0x8010002E) /* SCARD_E_NO_READERS_AVAILABLE */, unchecked((int)0x80100017) /* SCARD_E_READER_UNAVAILABLE */,
            unchecked((int)0x8010001C) /* SCARD_E_CARD_UNSUPPORTED */, unchecked((int)0x80090016) /* NTE_BAD_KEYSET */,
            unchecked((int)0x80090019) /* NTE_KEYSET_NOT_DEF */, unchecked((int)0x8009000D) /* NTE_NO_KEY */ };
        public static bool? Gone(int hr) { return Array.IndexOf(GONE, hr) >= 0 ? (bool?)true : null; }

        [System.Runtime.InteropServices.DllImport("ncrypt.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        static extern int NCryptOpenStorageProvider(out IntPtr prov, string name, int flags);
        [System.Runtime.InteropServices.DllImport("ncrypt.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        static extern int NCryptOpenKey(IntPtr prov, out IntPtr key, string name, int legacySpec, int flags);
        [System.Runtime.InteropServices.DllImport("ncrypt.dll")]
        static extern int NCryptFreeObject(IntPtr h);

        // true = plugged in, false = pulled out, null = not checked; why = the code seen (the sign log / test-token)
        static bool? PresentNow(X509Certificate2 c, out string why)
        {
            why = ""; KEY_PROV_INFO i;
            if (!Info(c, out i)) { why = "no key info"; return null; }
            if (i.ProvType != 0)
            {
                IntPtr h;
                if (CryptAcquireContext(out h, i.Container, i.Provider, i.ProvType, CRYPT_SILENT | (i.Flags & CRYPT_MACHINE_KEYSET))) { CryptReleaseContext(h, 0); why = "open"; return true; }
                int e = LastHr(); why = "0x" + e.ToString("X8"); return Gone(e) == true ? (bool?)false : null;
            }
            IntPtr p = IntPtr.Zero, k = IntPtr.Zero;
            try
            {
                int e = NCryptOpenStorageProvider(out p, i.Provider, 0);
                if (e != 0) { why = "0x" + e.ToString("X8"); return Gone(e) == true ? (bool?)false : null; }
                e = NCryptOpenKey(p, out k, i.Container, i.KeySpec, 0x40 /* NCRYPT_SILENT_FLAG */ | (i.Flags & 0x20 /* NCRYPT_MACHINE_KEY_FLAG */));
                if (e == 0) { why = "open"; return true; }
                why = "0x" + e.ToString("X8"); return Gone(e) == true ? (bool?)false : null;
            }
            finally { if (k != IntPtr.Zero) NCryptFreeObject(k); if (p != IntPtr.Zero) NCryptFreeObject(p); }
        }
        // the same, on a thread of its own: a token that does not answer within ms is "not checked", the hello goes on
        public static bool? Present(X509Certificate2 c, int ms, out string why)
        {
            bool? res = null; string w = "timeout";
            System.Threading.Thread t = new System.Threading.Thread(delegate () { try { string w2; res = PresentNow(c, out w2); w = w2; } catch (Exception x) { w = x.GetType().Name; } });
            t.IsBackground = true; t.Start();
            if (!t.Join(ms)) { why = "timeout"; return null; }
            why = w; return res;
        }

        public override byte[] SignHash(byte[] hash, HashAlgorithmName alg, RSASignaturePadding padding)
        {
            if (alg != HashAlgorithmName.SHA256 || padding != RSASignaturePadding.Pkcs1 || hash == null || hash.Length != 32) throw new CryptographicException("only RSA-SHA256 PKCS#1 v1.5");
            if (prov == IntPtr.Zero) throw new ObjectDisposedException("CspKey");
            IntPtr t;
            if (!CryptCreateHash(prov, CALG_SHA_256, IntPtr.Zero, 0, out t)) throw new CryptographicException(LastHr());
            try
            {
                if (!CryptSetHashParam(t, HP_HASHVAL, hash, 0)) throw new CryptographicException(LastHr());
                int n = 0;
                if (!CryptSignHash(t, spec, null, 0, null, ref n)) throw new CryptographicException(LastHr());
                byte[] s = new byte[n];
                if (!CryptSignHash(t, spec, null, 0, s, ref n)) throw new CryptographicException(LastHr());
                if (n != s.Length) Array.Resize(ref s, n);
                Array.Reverse(s);                                                    // CryptoAPI gives it little-endian
                return s;
            }
            finally { CryptDestroyHash(t); }
        }
        public override bool VerifyHash(byte[] hash, byte[] signature, HashAlgorithmName alg, RSASignaturePadding padding) { return pub.VerifyHash(hash, signature, alg, padding); }
        public override RSAParameters ExportParameters(bool includePrivate) { if (includePrivate) throw new CryptographicException("the token key stays on the token"); return pub.ExportParameters(false); }
        public override void ImportParameters(RSAParameters p) { throw new NotSupportedException(); }
        protected override void Dispose(bool disposing) { if (prov != IntPtr.Zero) { CryptReleaseContext(prov, 0); prov = IntPtr.Zero; } base.Dispose(disposing); }
    }

    static class Program
    {
        static readonly Dictionary<string, RSA> keys = new Dictionary<string, RSA>();   // kept open: the token asks the PIN once per run
        static string pinHow;   // this sign's key opening: "panel", "panel, not taken" (the token window asked) or "window"; null = key already open
        static readonly JavaScriptSerializer json = new JavaScriptSerializer { MaxJsonLength = 64 * 1024 * 1024 };

        public const string HOST = "com.visiontech.gramgninja.ftosigner";
        public const string STORE_ID = "aafcpdejpfbkcnglhihleoiaalnfhlko";

        /* Chrome starts the host with the caller's origin as the first argument (and --parent-window=… on Windows).
           Anything else is a person or a script: no arguments = install with a confirm box (double-click). */
        [STAThread]
        static int Main(string[] args)
        {
            if (args.Length > 0 && args[0].StartsWith("chrome-extension://")) { CleanOld(); return Host(); }
            if (args.Length > 0 && args[0] == "test-sign") return TestSign(args);
            if (args.Length > 0 && args[0] == "test-csp") return TestCsp(args);
            if (args.Length > 0 && args[0] == "test-token") return TestToken(args);
            if (args.Length > 0 && args[0] == "install") return Install(args, true);
            if (args.Length > 0 && args[0] == "uninstall") return Uninstall(args.Length > 1 && args[1] == "/quiet");
            if (args.Length == 0) return Install(args, false);
            return 64;
        }

        public const string NAME = "GramG Ninja Signer";
        public const string EXE = "GramGNinjaSigner.exe";
        const string APPS_KEY = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\GramGNinjaSigner";

        static string Base() { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "GramGNinja"); }
        public static string Dir() { return Path.Combine(Base(), "Signer"); }
        static string OldDir() { return Path.Combine(Base(), "FtoSigner"); }      // 1.0.0 test installs (PC2, 7 Dec 2026)

        static readonly string[] REG = {
            @"Software\Google\Chrome\NativeMessagingHosts\" + HOST,
            @"Software\Microsoft\Edge\NativeMessagingHosts\" + HOST
        };

        static void Say(bool quiet, string text, System.Windows.Forms.MessageBoxIcon icon)
        {
            if (!quiet) System.Windows.Forms.MessageBox.Show(text, NAME + " " + Signer.VER, System.Windows.Forms.MessageBoxButtons.OK, icon);
        }

        // other copies of the helper that Chrome still runs (not this process): they lock their exe
        static void StopOthers(string processName)
        {
            int me = Process.GetCurrentProcess().Id;
            foreach (Process p in Process.GetProcessesByName(processName))
                try { if (p.Id != me) { p.Kill(); p.WaitForExit(3000); } } catch (Exception) { } finally { p.Dispose(); }
        }

        // an update leaves the running exe renamed to *.old-<ticks> (Windows lets a running exe be renamed, not replaced)
        public static void CleanOld()
        {
            try { foreach (string f in Directory.GetFiles(Dir(), EXE + ".old-*")) try { File.Delete(f); } catch (Exception) { } } catch (Exception) { }
        }

        /* install [/quiet] [extension-id …] — copies this exe to %LOCALAPPDATA%\GramGNinja\Signer\GramGNinjaSigner.exe, writes
           the host manifest (the store extension, plus any extra IDs given, e.g. an unpacked test copy), registers it for
           Chrome and Edge and lists it in Settings → Apps, all for this Windows user only (HKCU, no admin). Works while
           Chrome is using an older copy (the old file is renamed aside). Moves a 1.0.0 "FtoSigner" install over. Exit 0 = done. */
        // the allowed_origins of the manifest already there; only well-formed extension origins, anything else dropped
        public static List<string> KeptOrigins(string manifest)
        {
            List<string> o = new List<string>();
            try
            {
                if (!File.Exists(manifest)) return o;
                Dictionary<string, object> m = json.Deserialize<Dictionary<string, object>>(File.ReadAllText(manifest, Encoding.UTF8));
                object v;
                if (m == null || !m.TryGetValue("allowed_origins", out v) || !(v is System.Collections.ArrayList)) return o;
                foreach (object x in (System.Collections.ArrayList)v)
                {
                    string s = x as string;
                    if (s != null && System.Text.RegularExpressions.Regex.IsMatch(s, "^chrome-extension://[a-p]{32}/$") && !o.Contains(s)) o.Add(s);
                }
            }
            catch (Exception) { }
            return o;
        }

        static int Install(string[] args, bool cmdLine)
        {
            bool quiet = false;
            List<string> ids = new List<string> { STORE_ID };
            for (int i = 1; i < args.Length; i++)
            {
                if (args[i] == "/quiet") { quiet = true; continue; }
                if (System.Text.RegularExpressions.Regex.IsMatch(args[i], "^[a-p]{32}$") && !ids.Contains(args[i])) ids.Add(args[i]);
            }
            try
            {
                if (!quiet && !cmdLine && System.Windows.Forms.MessageBox.Show(
                        "Install " + NAME + " for this Windows user?\n\nIt lets GramG Ninja (in Chrome or Edge) put your DSC signature on FTOs, after you type the token PIN. It signs only — it never sends anything itself.",
                        NAME + " " + Signer.VER, System.Windows.Forms.MessageBoxButtons.OKCancel, System.Windows.Forms.MessageBoxIcon.Question) != System.Windows.Forms.DialogResult.OK)
                    return 1;
                string dir = Dir();
                Directory.CreateDirectory(dir);
                CleanOld();
                string self = System.Reflection.Assembly.GetExecutingAssembly().Location;
                string exe = Path.Combine(dir, EXE);
                if (!string.Equals(Path.GetFullPath(self), Path.GetFullPath(exe), StringComparison.OrdinalIgnoreCase))
                {
                    if (File.Exists(exe))
                    {
                        try { File.Delete(exe); }
                        catch (Exception) { File.Move(exe, exe + ".old-" + DateTime.Now.Ticks); }   // Chrome is running it: rename aside
                    }
                    File.Copy(self, exe, false);
                }
                Dictionary<string, object> m = new Dictionary<string, object>();
                m["name"] = HOST;
                m["description"] = NAME + " (DSC signature on FTO XML)";
                m["path"] = exe;
                m["type"] = "stdio";
                List<string> origins = new List<string>();
                foreach (string id in ids) origins.Add("chrome-extension://" + id + "/");
                // 1.2.2: extension IDs an earlier install let in (a test copy given on its command line) stay let in, so a
                // double-click update no longer shuts that copy out ("Signer not set up", PC1 18 Dec 2026)
                foreach (string o in KeptOrigins(Path.Combine(dir, HOST + ".json"))) if (!origins.Contains(o)) origins.Add(o);
                m["allowed_origins"] = origins;
                string manifest = Path.Combine(dir, HOST + ".json");
                File.WriteAllText(manifest, json.Serialize(m), new UTF8Encoding(false));
                foreach (string k in REG)
                    using (Microsoft.Win32.RegistryKey rk = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(k)) rk.SetValue("", manifest);
                using (Microsoft.Win32.RegistryKey a = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(APPS_KEY))
                {
                    a.SetValue("DisplayName", NAME);
                    a.SetValue("DisplayVersion", Signer.VER);
                    a.SetValue("Publisher", "VisionTech");
                    a.SetValue("DisplayIcon", exe + ",0");
                    a.SetValue("InstallLocation", dir);
                    a.SetValue("UninstallString", "\"" + exe + "\" uninstall");
                    a.SetValue("QuietUninstallString", "\"" + exe + "\" uninstall /quiet");
                    a.SetValue("URLInfoAbout", "https://deowb.subho.net");
                    a.SetValue("InstallDate", DateTime.Now.ToString("yyyyMMdd"));
                    a.SetValue("EstimatedSize", (int)Math.Max(1, new FileInfo(exe).Length / 1024), Microsoft.Win32.RegistryValueKind.DWord);
                    a.SetValue("NoModify", 1, Microsoft.Win32.RegistryValueKind.DWord);
                    a.SetValue("NoRepair", 1, Microsoft.Win32.RegistryValueKind.DWord);
                }
                // a 1.0.0 test install ("FtoSigner"): its registry entries were just pointed here; keep its sign log, drop the rest
                string old = OldDir();
                if (Directory.Exists(old))
                {
                    StopOthers("FtoSigner");
                    string oldLog = Path.Combine(old, "sign-log.txt"), newLog = Path.Combine(dir, "sign-log.txt");
                    try { if (File.Exists(oldLog)) File.AppendAllText(newLog, File.ReadAllText(oldLog, Encoding.UTF8), Encoding.UTF8); } catch (Exception) { }
                    try { Directory.Delete(old, true); } catch (Exception) { }
                }
                Say(quiet, "Installed. Go back to the portal page in Chrome or Edge.", System.Windows.Forms.MessageBoxIcon.Information);
                return 0;
            }
            catch (Exception e)
            {
                Say(quiet, "Could not install: " + e.Message, System.Windows.Forms.MessageBoxIcon.Error);
                return 2;
            }
        }

        /* uninstall [/quiet] — Settings → Apps → Uninstall runs this. Removes the Chrome / Edge registration, the Apps entry
           and the whole folder (this exe included: a hidden cmd deletes it two seconds after this process ends). */
        static int Uninstall(bool quiet)
        {
            try
            {
                if (!quiet && System.Windows.Forms.MessageBox.Show("Remove " + NAME + " from this PC?\n\nGramG Ninja can then no longer sign FTOs on this PC.",
                        NAME + " " + Signer.VER, System.Windows.Forms.MessageBoxButtons.OKCancel, System.Windows.Forms.MessageBoxIcon.Question) != System.Windows.Forms.DialogResult.OK)
                    return 1;
                foreach (string k in REG) Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(k, false);
                Microsoft.Win32.Registry.CurrentUser.DeleteSubKeyTree(APPS_KEY, false);
                StopOthers(Path.GetFileNameWithoutExtension(EXE));
                string dir = Dir();
                if (Directory.Exists(dir))
                {
                    try { Directory.Delete(dir, true); }
                    catch (Exception)
                    {
                        ProcessStartInfo p = new ProcessStartInfo("cmd.exe", "/c ping 127.0.0.1 -n 3 >nul & rmdir /s /q \"" + dir + "\" & rmdir \"" + Base() + "\"");
                        p.CreateNoWindow = true; p.UseShellExecute = false; p.WindowStyle = ProcessWindowStyle.Hidden;
                        Process.Start(p);
                    }
                }
                try { if (Directory.Exists(Base()) && Directory.GetFileSystemEntries(Base()).Length == 0) Directory.Delete(Base()); } catch (Exception) { }
                Say(quiet, NAME + " removed.", System.Windows.Forms.MessageBoxIcon.Information);
                return 0;
            }
            catch (Exception e)
            {
                Say(quiet, "Could not remove: " + e.Message, System.Windows.Forms.MessageBoxIcon.Error);
                return 2;
            }
        }

        /* test-csp <in.xml> <thumbprint> <out.xml> [<pin> | -]: the 1.2.1 CSP way on a certificate of this user's store (tools/test-signer-pin.js,
           a software CSP key made for the test): "-" skips the PIN step; a PIN the CSP has no parameter for must fall back */
        static int TestCsp(string[] a)
        {
            try
            {
                X509Store st = new X509Store(StoreName.My, StoreLocation.CurrentUser);
                st.Open(OpenFlags.ReadOnly);
                X509Certificate2 c = null;
                try { foreach (X509Certificate2 x in st.Certificates) if (string.Equals(x.Thumbprint, a[2], StringComparison.OrdinalIgnoreCase)) c = x; }
                finally { st.Close(); }
                if (c == null) { Console.WriteLine("ERR notfound"); return 2; }
                string why;
                char[] pin = a.Length > 4 && a[4] != "-" ? a[4].ToCharArray() : null;
                RSA k = CspKey.Open(c, pin, out why);
                Console.WriteLine(k != null ? "CSP " + ((CspKey)k).Provider : "FALLBACK " + why);
                if (k == null) k = c.GetRSAPrivateKey();
                string dig;
                byte[] o = Signer.Sign(File.ReadAllBytes(a[1]), c, h => k.SignHash(h, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1), out dig);
                File.WriteAllBytes(a[3], o);
                k.Dispose();
                Console.WriteLine("OK " + dig);
                return 0;
            }
            catch (SignError e) { Console.WriteLine("ERR " + e.Code + " " + e.Message); return 2; }
            catch (Exception e) { Console.WriteLine("ERR " + e.GetType().Name + " " + e.Message + " 0x" + e.HResult.ToString("X8")); return 3; }
        }

        /* test-token: one line per certificate of this user's store that has a key — thumbprint, on a DSC token or not,
           its provider and plugged in or not, as the hello says them (no names). test-token class <provider>: TOKEN or
           NOT for that provider name; test-token gone <hex>: what that error code means to the plugged-in check. */
        static int TestToken(string[] a)
        {
            if (a.Length > 2 && a[1] == "class") { Console.WriteLine(CspKey.IsTokenProvider(a[2]) ? "TOKEN" : "NOT"); return 0; }
            if (a.Length > 2 && a[1] == "gone") { bool? g = CspKey.Gone(unchecked((int)Convert.ToUInt32(a[2].Replace("0x", ""), 16))); Console.WriteLine(g == true ? "GONE" : "UNKNOWN"); return 0; }
            X509Store st = new X509Store(StoreName.My, StoreLocation.CurrentUser);
            st.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            try
            {
                foreach (X509Certificate2 c in st.Certificates)
                {
                    if (!c.HasPrivateKey) continue;
                    string prov = CspKey.TokenProvider(c), why = "";
                    bool? here = prov != null ? CspKey.Present(c, 4000, out why) : null;
                    Console.WriteLine(c.Thumbprint + " " + (prov != null ? "TOKEN here=" + (here == null ? "null" : here.Value ? "true" : "false") + " why=" + why + " prov=" + prov : "NOT"));
                }
            }
            finally { st.Close(); }
            return 0;
        }

        static int TestSign(string[] a)
        {
            try
            {
                X509Certificate2 c = new X509Certificate2(a[2], a[3], X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet);
                RSA k = c.GetRSAPrivateKey();
                if (a.Length > 5) { string how; k = Pin.Apply(k, a[5].ToCharArray(), out how); Console.WriteLine("PIN " + how); }
                string dig;
                byte[] o = Signer.Sign(File.ReadAllBytes(a[1]), c, h => k.SignHash(h, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1), out dig);
                File.WriteAllBytes(a[4], o);
                Console.WriteLine("OK " + dig);
                return 0;
            }
            catch (SignError e) { Console.WriteLine("ERR " + e.Code + " " + e.Message); return 2; }
            catch (Exception e) { Console.WriteLine("ERR " + e.GetType().Name + " " + e.Message); return 3; }
        }

        static int Host()
        {
            Stream stdin = Console.OpenStandardInput();
            Stream stdout = Console.OpenStandardOutput();
            while (true)
            {
                byte[] len = ReadN(stdin, 4);
                if (len == null) return 0;                                 // Chrome closed the port
                int n = BitConverter.ToInt32(len, 0);
                if (n <= 0 || n > 64 * 1024 * 1024) return 1;
                byte[] body = ReadN(stdin, n);
                if (body == null) return 0;
                Dictionary<string, object> res;
                object id = null;
                string text = Encoding.UTF8.GetString(body);
                Array.Clear(body, 0, body.Length);
                bool pin = false;
                try
                {
                    Dictionary<string, object> req = json.Deserialize<Dictionary<string, object>>(text);
                    req.TryGetValue("id", out id);
                    pin = req.ContainsKey("pin");
                    res = Handle(req);
                }
                catch (SignError e) { res = Err(e.Code, e.Message); }
                catch (Exception e) { res = Err("badmsg", e.Message); }
                if (pin) Pin.Wipe(text);                                   // what .NET's own JSON reader copied meanwhile is out of reach
                res["id"] = id;
                byte[] outb = Encoding.UTF8.GetBytes(json.Serialize(res));
                stdout.Write(BitConverter.GetBytes(outb.Length), 0, 4);
                stdout.Write(outb, 0, outb.Length);
                stdout.Flush();
            }
        }

        static byte[] ReadN(Stream s, int n)
        {
            byte[] b = new byte[n];
            int got = 0;
            while (got < n)
            {
                int r = s.Read(b, got, n - got);
                if (r <= 0) return null;
                got += r;
            }
            return b;
        }

        static Dictionary<string, object> Err(string code, string msg)
        {
            Dictionary<string, object> d = new Dictionary<string, object>();
            d["ok"] = false; d["error"] = code; d["msg"] = msg;
            return d;
        }

        static string Str(Dictionary<string, object> r, string k)
        {
            object v;
            return r.TryGetValue(k, out v) && v != null ? v.ToString() : "";
        }

        static Dictionary<string, object> Handle(Dictionary<string, object> req)
        {
            string cmd = Str(req, "cmd");
            if (cmd == "hello") return Hello();
            if (cmd == "sign") return Sign(req);
            if (cmd == "pin") return PinMsg(req);
            throw new SignError("badmsg", "Unknown command.");
        }

        // the panel's PIN box: held for the next key opening, never answered back, never logged
        static Dictionary<string, object> PinMsg(Dictionary<string, object> req)
        {
            object v; req.TryGetValue("pin", out v);
            string p = v as string; req["pin"] = null;
            if (string.IsNullOrEmpty(p)) { Pin.Forget(); Dictionary<string, object> f = new Dictionary<string, object>(); f["ok"] = true; f["pin"] = "none"; return f; }
            try
            {
                if (p.Length > 32) throw new SignError("badmsg", "The PIN is too long.");
                Dictionary<string, object> r = new Dictionary<string, object>();
                r["ok"] = true;
                if (keys.Count > 0) { Pin.Forget(); r["pin"] = "open"; return r; }   // the token is already unlocked for this run
                Pin.Hold(p.ToCharArray());
                r["pin"] = "held";
                return r;
            }
            finally { Pin.Wipe(p); }
        }

        static Dictionary<string, object> Hello()
        {
            List<object> list = new List<object>();
            X509Store st = new X509Store(StoreName.My, StoreLocation.CurrentUser);
            st.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            try
            {
                foreach (X509Certificate2 c in st.Certificates)
                {
                    Dictionary<string, object> d = new Dictionary<string, object>();
                    d["sha256"] = Signer.Hex(Sha(c.RawData));
                    d["cn"] = Signer.Cn(c);
                    d["issuer"] = c.GetNameInfo(X509NameType.SimpleName, true);
                    d["from"] = c.NotBefore.ToString("yyyy-MM-dd");
                    d["to"] = c.NotAfter.ToString("yyyy-MM-dd");
                    d["key"] = c.HasPrivateKey;
                    // 1.2.2: on a DSC token? plugged in? (a key open for this run's signing is plugged in: not asked again)
                    string prov = c.HasPrivateKey ? CspKey.TokenProvider(c) : null;
                    d["tok"] = prov != null;
                    if (prov != null)
                    {
                        string why; string sha = (string)d["sha256"];
                        d["prov"] = prov;
                        d["here"] = keys.ContainsKey(sha) ? (bool?)true : CspKey.Present(c, 4000, out why);
                    }
                    list.Add(d);
                }
            }
            finally { st.Close(); }
            Dictionary<string, object> r = new Dictionary<string, object>();
            r["ok"] = true; r["ver"] = Signer.VER; r["certs"] = list;
            r["tokIn"] = true;   // 1.2.2: each cert says tok (on a DSC token) and, for those, here (plugged in: true/false/null)
            r["pinIn"] = true; r["pin"] = keys.Count > 0 ? "open" : Pin.Held() ? "held" : "none";
            return r;
        }

        static byte[] Sha(byte[] b) { using (SHA256 h = SHA256.Create()) return h.ComputeHash(b); }

        static Dictionary<string, object> Sign(Dictionary<string, object> req)
        {
            Stopwatch sw = Stopwatch.StartNew();
            string name = Str(req, "name");
            byte[] want, xml;
            try { want = Convert.FromBase64String(Str(req, "cert")); }
            catch (FormatException) { throw new SignError("badcert", "The enrolled certificate from the portal could not be read."); }
            try { xml = Convert.FromBase64String(Str(req, "xml")); }
            catch (FormatException) { throw new SignError("badxml", "The FTO file could not be read."); }
            string certSha = Signer.Hex(Sha(want));
            string result = "?";
            pinHow = null;
            try
            {
                X509Certificate2 cert = Find(want);
                RSA key = Key(cert, certSha);
                string dig;
                byte[] signedXml;
                try
                {
                    signedXml = Signer.Sign(xml, cert, h => key.SignHash(h, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1), out dig);
                }
                catch (CryptographicException e)
                {
                    Drop(certSha);
                    string pc = Pin.Code(e.HResult, e.Message);
                    if (pc == "badpin") throw new SignError("badpin", "The token refused the PIN. Nothing was signed. Type it again carefully: the token locks after a few wrong tries.");
                    if (pc == "pinlocked") throw new SignError("pinlocked", "The token's PIN is blocked (too many wrong tries). Unblock it with the token's own software.");
                    // SCARD_W_CANCELLED_BY_USER 0x8010006E, ERROR_CANCELLED 0x800704C7, NTE_... user cancel
                    int hr = e.HResult;
                    if (hr == unchecked((int)0x8010006E) || hr == unchecked((int)0x800704C7) || e.Message.IndexOf("cancel", StringComparison.OrdinalIgnoreCase) >= 0)
                        throw new SignError("cancelled", "The token PIN window was closed. Nothing was signed.");
                    throw new SignError("signfail", "The token could not sign: " + e.Message + " (0x" + hr.ToString("X8") + ")");
                }
                Dictionary<string, object> r = new Dictionary<string, object>();
                r["ok"] = true;
                r["signed"] = Convert.ToBase64String(signedXml);
                r["digest"] = dig;
                r["ms"] = sw.ElapsedMilliseconds;
                result = "OK " + dig + (pinHow != null ? "\tpin " + pinHow : "");
                return r;
            }
            catch (SignError e) { result = "ERR " + e.Code + (pinHow != null ? "\tpin " + pinHow : ""); throw; }
            catch (Exception e) { result = "ERR " + e.GetType().Name; throw; }
            finally { Pin.Forget(); Log(name, certSha, Signer.Hex(Sha(xml)), result); }   // a held PIN lives until the first sign, used or not
        }

        static X509Certificate2 Find(byte[] want)
        {
            X509Certificate2 hit = null;
            X509Store st = new X509Store(StoreName.My, StoreLocation.CurrentUser);
            st.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            try
            {
                foreach (X509Certificate2 c in st.Certificates)
                    if (Signer.Same(c.RawData, want)) { hit = c; break; }
            }
            finally { st.Close(); }
            if (hit == null)
            {
                string cn = "";
                try { cn = Signer.Cn(new X509Certificate2(want)); } catch (Exception) { throw new SignError("badcert", "The enrolled certificate from the portal could not be read."); }
                throw new SignError("notfound", "The DSC of " + cn + " is not on this PC. Plug in the token and try again.");
            }
            DateTime now = DateTime.Now;
            if (now < hit.NotBefore) throw new SignError("notyet", "The DSC is valid only from " + hit.NotBefore.ToString("dd-MM-yyyy") + ".");
            if (now > hit.NotAfter) throw new SignError("expired", "The DSC expired on " + hit.NotAfter.ToString("dd-MM-yyyy") + ".");
            if (!hit.HasPrivateKey) throw new SignError("nokey", "The DSC is on this PC but its key is not — plug in the token.");
            if (hit.GetRSAPublicKey() == null) throw new SignError("notrsa", "The DSC does not carry an RSA key.");
            return hit;
        }

        static RSA Key(X509Certificate2 cert, string sha)
        {
            RSA k;
            if (keys.TryGetValue(sha, out k)) return k;
            // the panel's PIN, if one is held: given to the key now, then wiped (used once, whatever happens)
            char[] p = Pin.Take();
            try
            {
                string why = "";
                if (p != null)
                {
                    // a key in an old-style token CSP: the CSP itself takes the PIN (1.2.1); null = it cannot, the old way below
                    CspKey ck;
                    try { ck = CspKey.Open(cert, p, out why); }
                    catch (CryptographicException e) { throw PinError(e); }
                    if (ck != null) { pinHow = "panel (CSP " + ck.Provider + ")"; keys[sha] = ck; return ck; }
                }
                try { k = cert.GetRSAPrivateKey(); }
                catch (CryptographicException e) { throw new SignError("nokey", "The token key could not be opened: " + e.Message); }
                if (k == null) throw new SignError("nokey", "The token key could not be opened.");
                if (p != null)
                {
                    try { k = Pin.Apply(k, p, out pinHow); }
                    catch (CryptographicException e) { throw PinError(e); }
                    if (why != "" && why != "not a CSP key") pinHow += " · CSP " + why;    // the sign log says why the CSP way was not taken
                }
                else pinHow = "window";
                keys[sha] = k;
                return k;
            }
            finally { if (p != null) Array.Clear(p, 0, p.Length); }
        }
        static SignError PinError(CryptographicException e)
        {
            string pc = Pin.Code(e.HResult, e.Message);
            if (pc == "badpin") return new SignError("badpin", "The token refused the PIN. Nothing was signed. Type it again carefully: the token locks after a few wrong tries.");
            if (pc == "pinlocked") return new SignError("pinlocked", "The token's PIN is blocked (too many wrong tries). Unblock it with the token's own software.");
            return new SignError("nokey", "The token key could not take the PIN: " + e.Message + " (0x" + e.HResult.ToString("X8") + ")");
        }
        // a key that failed: closed, so the next sign opens it again (and the token asks again)
        static void Drop(string sha) { RSA k; if (keys.TryGetValue(sha, out k)) { keys.Remove(sha); try { k.Dispose(); } catch (Exception) { } } }

        static void Log(string name, string certSha, string xmlSha, string result)
        {
            try
            {
                string dir = Program.Dir();
                Directory.CreateDirectory(dir);
                string line = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "\t" + name + "\tcert " + certSha + "\txml " + xmlSha + "\t" + result + "\r\n";
                File.AppendAllText(Path.Combine(dir, "sign-log.txt"), line, Encoding.UTF8);
            }
            catch (Exception) { }
        }
    }
}
