/* GramG Ninja Signer — a small Windows helper that puts the user's DSC signature on an FTO XML for the
   GramG Ninja browser extension, in the XML-signature layout the FTO pages expect (a job a Java applet did in old browsers).

   It ONLY signs. It never opens the network: the extension fetches the FTO XML from the portal and posts the
   signed XML back itself. The token PIN is typed by the user into the token's own (PROXKey / CSP) window.

   Chrome talks to it by native messaging (4-byte length + UTF-8 JSON on stdin/stdout). Messages:
     {"id":1,"cmd":"hello"}
        -> {"id":1,"ok":true,"ver":"1.0.0","certs":[{"sha256","cn","issuer","from","to","key"}]}   (no PIN asked)
     {"id":2,"cmd":"sign","cert":"<base64 DER of the enrolled certificate>","xml":"<base64 of the FTO XML file>","name":"<file name>"}
        -> {"id":2,"ok":true,"signed":"<base64 of the signed XML, UTF-8>","digest":"<DigestValue>","ms":123}
        -> {"id":2,"ok":false,"error":"code","msg":"…"}
   Error codes: notfound (the enrolled DSC is not in this PC's certificate store — token not plugged in?),
   expired, notyet, nokey, notrsa, badxml, nsxml, badcert, cancelled (PIN window closed), signfail, verifyfail, badmsg.
   nsxml: the FTO file declares XML namespaces. The applet parses without namespaces, and on such a file it makes a
   different digest from a correct signer (its signature is then invalid), so what the portal expects there is
   unknown: refused rather than guessed.

   Signature layout (the same as the old Java signer's, Apache XML Security): enveloped
   <Signature xmlns="http://www.w3.org/2000/09/xmldsig#"> appended to the root, C14N 1.0 (no comments),
   RSA-SHA256, Reference URI="" with enveloped-signature + C14N transforms, SHA-256 digest,
   KeyInfo = X509Data/X509Certificate then KeyValue/RSAKeyValue. Serialised as UTF-8 with
   <?xml version="1.0" encoding="UTF-8" standalone="no"?>. The new signature is checked again by .NET's own SignedXml
   on the re-read output before it is returned (the applet's "local verification"). An earlier signer's signature in
   the file is kept and signed over, as the applet does; it no longer verifies on its own after that (any enveloped
   signature over the whole document is broken by a later one), so only the new one is checked.

   Each sign is noted in %LOCALAPPDATA%\GramGNinja\Signer\sign-log.txt (time, file name, certificate SHA-256,
   XML SHA-256, result) — no XML content, no PIN.

   Install: double-click GramGNinjaSigner.exe, or  GramGNinjaSigner.exe install [/quiet] [extra-extension-id …]   (this user
   only; also listed in Settings → Apps, with the GramG Ninja logo). Remove: Settings → Apps, or  GramGNinjaSigner.exe uninstall [/quiet]
   Task Manager shows it as "GramG Ninja Signer" while Chrome uses it (first sign or ↻ Check until 15 min idle).
   Test-only command line (signs with a test key file, never a DSC):  GramGNinjaSigner.exe test-sign <in.xml> <key.p12> <password> <out.xml>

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
[assembly: System.Reflection.AssemblyVersion("1.1.1.0")]
[assembly: System.Reflection.AssemblyFileVersion("1.1.1.0")]
[assembly: System.Reflection.AssemblyInformationalVersion("1.1.1")]

namespace GramGNinja.SignerApp
{
    public class SignError : Exception
    {
        public readonly string Code;
        public SignError(string code, string msg) : base(msg) { Code = code; }
    }

    public static class Signer
    {
        public const string VER = "1.1.1";   // = the assembly version above; the extension asks for at least its FS_MIN
        const string DSIG = "http://www.w3.org/2000/09/xmldsig#";
        const string C14N = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
        const string ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
        const string SHA256URI = "http://www.w3.org/2001/04/xmlenc#sha256";
        const string RSASHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
        const string DECL = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"no\"?>";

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

    static class Program
    {
        static readonly Dictionary<string, RSA> keys = new Dictionary<string, RSA>();   // kept open: the token asks the PIN once per run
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
        static string OldDir() { return Path.Combine(Base(), "FtoSigner"); }      // 1.0.0 test installs (Dec 2026)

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

        static int TestSign(string[] a)
        {
            try
            {
                X509Certificate2 c = new X509Certificate2(a[2], a[3], X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet);
                RSA k = c.GetRSAPrivateKey();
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
                try
                {
                    Dictionary<string, object> req = json.Deserialize<Dictionary<string, object>>(Encoding.UTF8.GetString(body));
                    req.TryGetValue("id", out id);
                    res = Handle(req);
                }
                catch (SignError e) { res = Err(e.Code, e.Message); }
                catch (Exception e) { res = Err("badmsg", e.Message); }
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
            throw new SignError("badmsg", "Unknown command.");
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
                    list.Add(d);
                }
            }
            finally { st.Close(); }
            Dictionary<string, object> r = new Dictionary<string, object>();
            r["ok"] = true; r["ver"] = Signer.VER; r["certs"] = list;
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
                    keys.Remove(certSha);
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
                result = "OK " + dig;
                return r;
            }
            catch (SignError e) { result = "ERR " + e.Code; throw; }
            catch (Exception e) { result = "ERR " + e.GetType().Name; throw; }
            finally { Log(name, certSha, Signer.Hex(Sha(xml)), result); }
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
            try { k = cert.GetRSAPrivateKey(); }
            catch (CryptographicException e) { throw new SignError("nokey", "The token key could not be opened: " + e.Message); }
            if (k == null) throw new SignError("nokey", "The token key could not be opened.");
            keys[sha] = k;
            return k;
        }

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
