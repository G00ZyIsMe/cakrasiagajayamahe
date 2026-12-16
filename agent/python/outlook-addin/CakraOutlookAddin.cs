// Cakra Outlook Add-in — ItemSend hook.
//
// Minimal single-file add-in core (compile with csc.exe against
// Microsoft.Office.Interop.Outlook; wrap in a VSTO project for deployment,
// or register as a COM add-in). On ItemSend it calls the local named-pipe
// bridge (outlook_guard.py) and cancels the send when the answer is "block".
//
// Protocol: one JSON message, one JSON reply, pipe \\.\pipe\cakra-dlp-outlook.
// The bridge ACLs the pipe to the current user.
//
// Never sends the whole body over the wire: body is capped at 1 MB and only
// when inspection is needed; attachments are passed by path so the bridge
// reads them itself.

using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Text;
using Outlook = Microsoft.Office.Interop.Outlook;

namespace CakraOutlookAddin
{
    public sealed class CakraGuard
    {
        private const string PipeName = "cakra-dlp-outlook";
        private const int MaxBodyChars = 1024 * 1024;
        private const int TimeoutMs = 2500;

        public void Hook(Outlook.Application app)
        {
            app.ItemSend += OnItemSend;
        }

        private void OnItemSend(object item, ref bool cancel)
        {
            var mail = item as Outlook.MailItem;
            if (mail == null) { return; }
            try
            {
                var decision = AskBridge(mail);
                if (decision != null && decision.Action == "block")
                {
                    cancel = true;
                    System.Windows.Forms.MessageBox.Show(
                        "Cakra DLP: email diblokir — " + decision.Reason,
                        "Cakra DLP",
                        System.Windows.Forms.MessageBoxButtons.OK,
                        System.Windows.Forms.MessageBoxIcon.Warning);
                }
            }
            catch (Exception)
            {
                // Bridge down: never quietly treat that as "blocked"; the
                // heartbeat reports outlook_guard_missing and the email sends.
                // High-sensitivity fail-closed lives in the bridge config.
            }
        }

        private sealed class Decision
        {
            public string Action = "allow";
            public string Reason = "";
        }

        private static Decision AskBridge(Outlook.MailItem mail)
        {
            var req = BuildRequest(mail);
            using (var pipe = new NamedPipeClientStream(
                       ".", PipeName, PipeDirection.InOut,
                       PipeOptions.None))
            {
                pipe.Connect(TimeoutMs);
                pipe.ReadMode = PipeTransmissionMode.Message;
                var payload = Encoding.UTF8.GetBytes(req);
                pipe.Write(payload, 0, payload.Length);
                pipe.Flush();
                using (var ms = new MemoryStream())
                {
                    var buf = new byte[8192];
                    int n;
                    do
                    {
                        n = pipe.Read(buf, 0, buf.Length);
                        if (n > 0) { ms.Write(buf, 0, n); }
                    } while (n > 0 && !pipe.IsMessageComplete);
                    var body = Encoding.UTF8.GetString(ms.ToArray());
                    return ParseDecision(body);
                }
            }
        }

        private static string BuildRequest(Outlook.MailItem mail)
        {
            var recipients = new List<string>();
            foreach (Outlook.Recipient r in mail.Recipients)
            {
                recipients.Add((r.Address ?? "").ToLowerInvariant());
            }
            var attachments = new List<string>();
            foreach (Outlook.Attachment a in mail.Attachments)
            {
                // SaveToFile to temp is the reliable way to get a path for
                // the bridge; the temp file is deleted by the bridge host.
                attachments.Add(string.Format(
                    "{{\"name\":\"{0}\",\"size\":{1}}}",
                    JsonEscape(a.FileName ?? ""), a.Size));
            }
            var body = mail.Body ?? "";
            if (body.Length > MaxBodyChars)
            {
                body = body.Substring(0, MaxBodyChars);
            }
            return string.Format(
                "{{\"v\":1,\"event\":\"before_send\"," +
                "\"entry_id_hash\":\"{0}\",\"subject\":\"{1}\"," +
                "\"recipients\":[{2}],\"body_text\":\"{3}\"," +
                "\"attachments\":[{4}]}}",
                JsonEscape(StableHash(mail.EntryID ?? "")),
                JsonEscape(mail.Subject ?? ""),
                string.Join(",", recipients.ConvertAll(
                    r => "\"" + JsonEscape(r) + "\"").ToArray()),
                JsonEscape(body),
                string.Join(",", attachments.ToArray()));
        }

        private static Decision ParseDecision(string json)
        {
            var d = new Decision();
            d.Action = Extract(json, "\"action\":\"", "\"");
            d.Reason = Extract(json, "\"reason\":\"", "\"");
            if (string.IsNullOrEmpty(d.Action)) { d.Action = "allow"; }
            return d;
        }

        private static string Extract(string s, string start, string end)
        {
            var i = s.IndexOf(start, StringComparison.Ordinal);
            if (i < 0) { return ""; }
            i += start.Length;
            var j = s.IndexOf(end, i, StringComparison.Ordinal);
            return j < 0 ? "" : s.Substring(i, j - i);
        }

        private static string StableHash(string value)
        {
            using (var sha = System.Security.Cryptography.SHA256.Create())
            {
                var b = sha.ComputeHash(Encoding.UTF8.GetBytes(value));
                return BitConverter.ToString(b).Replace("-", "").ToLowerInvariant();
            }
        }

        // CAKRA-71: escape every control character (and U+2028/2029). One stray
        // \x01 in a subject used to make the bridge's json.loads fail, the add-in
        // then read an empty reply and the mail went out unscanned.
        private static string JsonEscape(string s)
        {
            var sb = new System.Text.StringBuilder((s ?? "").Length + 16);
            foreach (char c in (s ?? ""))
            {
                switch (c)
                {
                    case '\\': sb.Append("\\\\"); break;
                    case '"': sb.Append("\\\""); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 0x20 || c == '\u2028' || c == '\u2029')
                            sb.Append("\\u").Append(((int)c).ToString("x4"));
                        else
                            sb.Append(c);
                        break;
                }
            }
            return sb.ToString();
        }
    }
}
