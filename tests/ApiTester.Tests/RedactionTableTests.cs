using System.Text;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>The one table of what is hidden in a file that is shared and what has to stay readable, for the
/// addresses, the form fields and the bodies that every record is made of.</summary>
public class RedactionTableTests
{
    private const string Value = "SYNTHVALUE";

    /// <summary>A name as it stands in an address or a form, and whether its value is a credential.</summary>
    public static TheoryData<string, bool> Names => new()
    {
        { "access_token", true },
        { "access%5Ftoken", true },
        { "access%5ftoken", true },
        { "%61ccess_token", true },
        { "user[password]", true },
        { "user%5Bpassword%5D", true },
        { "data%5Buser%5D%5Bpassword%5D", true },
        { "token[]", true },
        { "token%5B%5D", true },
        { "user[token][0]", true },
        { "client+secret", true },
        { "token[current]", true },
        { "api_key[value]", true },
        { "api_key%5Bvalue%5D", true },
        { "credentials[0][primary]", true },
        { "password[old][0]", true },

        { "page", false },
        { "filter[status]", false },
        { "filter%5Bstatus%5D", false },
        { "ids[]", false },
        { "ids[0]", false },
        { "token[name]", false },
        { "token[type]", false },
        { "tokens[count]", false },
        { "credentials[username]", false },
        { "nextPageToken", false },
        { "user%5Bname%5D", false },
        { "100%25", false },
        { "%zz", false },
        { "[]", false },
    };

    [Theory, MemberData(nameof(Names))]
    public void A_name_says_the_same_however_it_is_written(string name, bool hidden)
    {
        foreach (string written in new[]
        {
            MarkdownSecrets.RedactUrl($"https://api.example/x?a=1&{name}={Value}&b=2"),
            MarkdownSecrets.RedactBody($"a=1&{name}={Value}&b=2", "application/x-www-form-urlencoded"),
        })
        {
            Assert.Equal(hidden, !written.Contains(Value));
            // The rest is as it was, the name as it was written too.
            Assert.Contains("a=1&", written);
            Assert.Contains(name + "=", written);
            Assert.EndsWith("&b=2", written);
        }
    }

    /// <summary>A body as text, its type, and whether <see cref="Value"/> in it is a credential.</summary>
    public static TheoryData<string, string?, bool> Bodies => new()
    {
        { """{"name":"José","access_token":"SYNTHVALUE"}""", "application/json", true },
        { """{"user":{"pin":1,"password":"SYNTHVALUE"}}""", "application/vnd.api+json", true },
        { "<login><user>José</user><password>SYNTHVALUE</password></login>", "application/xml", true },
        { "id: 1\nevent: signed-in\ndata: {\"access_token\":\"SYNTHVALUE\"}\n\n", "text/event-stream", true },
        // Cut in the middle, as a preview or a long difference is.
        { """{"session":{"access_token":"SYNTHVALUE""", "application/json", true },
        { """{"session":{"access_token":"SYNTHVALUE\""", "application/json", true },
        { "<login><password>SYNTHVALUE", "application/xml", true },
        { "<login><password><![CDATA[SYNTHVALUE", "application/xml", true },
        { "<login password=\"SYNTHVALUE", "application/xml", true },

        { """{"name":"SYNTHVALUE","note":"José"}""", "application/json", false },
        { """{"user":{"name":"SYNTHVALUE""", "application/json", false },
        { "<user><name>SYNTHVALUE</name></user>", "application/xml", false },
        { "<user><name>SYNTHVALUE", "application/xml", false },
        { "data: {\"text\":\"SYNTHVALUE\"}\n\n", "text/event-stream", false },
        { "a password is SYNTHVALUE characters long", "text/plain", false },
    };

    [Theory, MemberData(nameof(Bodies))]
    public void A_body_says_the_same_in_every_charset(string body, string? type, bool hidden)
    {
        var unmarked = new UnicodeEncoding(bigEndian: false, byteOrderMark: false);
        foreach (var (charset, encoding, mark) in new[]
        {
            ("utf-8", Encoding.UTF8, false), ("utf-8", Encoding.UTF8, true), ("iso-8859-1", Encoding.Latin1, false),
            ("utf-16", Encoding.Unicode, true), ("utf-16", unmarked, false), ("utf-16be", Encoding.BigEndianUnicode, true), ("utf-16be", Encoding.BigEndianUnicode, false),
        })
        {
            byte[] sent = [.. mark ? encoding.GetPreamble() : [], .. encoding.GetBytes(body)];
            byte[] kept = HarWriter.RedactBytes(sent, $"{type}; charset={charset}");
            string read = encoding.GetString(kept);

            Assert.True(hidden == !read.Contains(Value), $"{charset}, mark {mark}: {read}");
            if (!hidden) Assert.Equal(sent, kept);
            else if (body.Contains("José")) Assert.Contains("José", read);
        }
    }

    private static byte[] Form(byte[] file) =>
        [.. Encoding.UTF8.GetBytes("--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nSYNTHVALUE\r\n" +
                                   "--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nkept\r\n" +
                                   "--b\r\nContent-Disposition: form-data; name=\"photo\"; filename=\"a.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n"),
         .. file, .. Encoding.UTF8.GetBytes("\r\n--b--\r\n")];

    [Fact]
    public void A_form_with_a_picture_in_it_loses_its_password_and_keeps_its_picture()
    {
        byte[] picture = [0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10, 0x4A, 0x46, 0x0D, 0x0A, 0x80, 0x9F, 0xFE];
        byte[] kept = HarWriter.RedactBytes(Form(picture), "multipart/form-data; boundary=b");

        string read = Encoding.Latin1.GetString(kept);
        Assert.DoesNotContain(Value, read);
        Assert.Contains("name=\"note\"\r\n\r\nkept\r\n", read);
        Assert.Contains(Encoding.Latin1.GetString(picture), read);
    }

    [Fact]
    public void Bytes_that_are_no_text_stay_as_they_are()
    {
        byte[] picture = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0x0D, 0xFF, 0xFE, 0x80];
        Assert.Equal(picture, HarWriter.RedactBytes(picture, "image/png"));
        Assert.Equal(picture, HarWriter.RedactBytes(picture, null));
    }
}
