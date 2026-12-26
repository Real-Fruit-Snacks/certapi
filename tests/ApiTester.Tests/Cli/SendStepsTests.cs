using ApiTester.Cli;
using ApiTester.Cli.Commands;
using ApiTester.Core;

namespace ApiTester.Tests.Cli;

/// <summary>The steps of `send` that turn options into parts of a request, called on their own.</summary>
public class SendStepsTests
{
    [Theory]
    [InlineData("https://h/p", "https://h/p?a=1")]
    [InlineData("https://h/p?x=2", "https://h/p?x=2&a=1")]
    [InlineData("https://h/p#top", "https://h/p?a=1#top")]
    [InlineData("https://h/p?x=2#top", "https://h/p?x=2&a=1#top")]
    public void Data_sent_with_G_goes_before_the_fragment(string url, string expected) =>
        Assert.Equal(expected, SendCommand.WithQuery(url, "a=1"));

    [Theory]
    [InlineData("https://h/files/report.pdf", "report.pdf")]
    [InlineData("https://h/files/report.pdf?v=2", "report.pdf")]
    [InlineData("https://h/files/", "files")]
    [InlineData("https://h/a%20b.txt", "a b.txt")]
    [InlineData("https://h/files/..%2Fup.txt", "up.txt")]
    public void The_remote_name_is_the_last_part_of_the_path(string url, string expected) =>
        Assert.Equal(expected, SendCommand.RemoteName(url));

    [Theory]
    [InlineData("https://h/")]
    [InlineData("not an address")]
    public void An_address_without_a_file_name_is_refused(string url) =>
        Assert.Contains("-O needs a URL", Assert.Throws<CliUsageException>(() => SendCommand.RemoteName(url)).Message);

    [Fact]
    public void A_capture_reads_the_body_or_a_header()
    {
        var rules = SendCommand.CaptureRules(["id = data.id", "trace=Header:X-Trace"]);
        Assert.Equal(("id", CaptureSource.Body, " data.id"), (rules[0].Variable, rules[0].Source, rules[0].Path));
        Assert.Equal(("trace", CaptureSource.Header, "X-Trace"), (rules[1].Variable, rules[1].Source, rules[1].Path));
    }

    [Theory]
    [InlineData("nothing")]
    [InlineData("=data.id")]
    [InlineData(" =data.id")]
    public void A_capture_without_a_name_is_refused(string spec) =>
        Assert.StartsWith("--capture", Assert.Throws<CliUsageException>(() => SendCommand.CaptureRules([spec])).Message);

    [Fact]
    public void An_assertion_that_cannot_be_read_names_its_option() =>
        Assert.StartsWith("--assert: ", Assert.Throws<CliUsageException>(() => SendCommand.AssertRules(["status == 200", "nonsense"])).Message);

    [Fact]
    public void Form_fields_keep_their_order_and_what_follows_the_first_equals_sign()
    {
        string file = Path.GetTempFileName();
        try
        {
            var parts = new List<MultipartPart>();
            SendCommand.AddFormParts(parts, ["note=a=b", $"doc=@{file};type=text/csv;filename=q.csv"]);
            Assert.Equal(new MultipartPart("note", "a=b", null), parts[0]);
            Assert.Equal(new MultipartPart("doc", null, file, "text/csv", "q.csv"), parts[1]);
        }
        finally { File.Delete(file); }
    }

    [Fact]
    public void A_form_field_without_a_name_is_a_usage_error_and_a_missing_file_a_data_error()
    {
        Assert.Throws<CliUsageException>(() => SendCommand.AddFormParts([], ["=x"]));
        Assert.Throws<CliDataException>(() => SendCommand.AddFormParts([], ["doc=@no-such-file.txt"]));
    }
}
