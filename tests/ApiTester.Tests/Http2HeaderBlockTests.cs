using System.Text;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>A header block of HTTP/2 may be cut anywhere and go on in the next frame. What is hidden in one
/// that is whole is hidden in one that is not.</summary>
public class Http2HeaderBlockTests
{
    private const string Token = "SYNTHTOKENSYNTHTOKEN";

    private static byte[] Frame(byte type, byte flags, int stream, byte[] payload) =>
        [(byte)(payload.Length >> 16), (byte)(payload.Length >> 8), (byte)payload.Length, type, flags, 0, 0, 0, (byte)stream, .. payload];

    /// <summary>A header with its name written out, neither compressed.</summary>
    private static byte[] Literal(string name, string value) =>
        [0, (byte)name.Length, .. Encoding.ASCII.GetBytes(name), (byte)value.Length, .. Encoding.ASCII.GetBytes(value)];

    private static List<string> Shown(byte[] bytes, bool includeSecrets = false) =>
        Http2FrameReader.Read(bytes, WireDirection.Sent, null, includeSecrets).Frames.Select(f => f.ToString()).ToList();

    [Fact]
    public void A_token_that_goes_on_in_the_next_frame_is_hidden_wherever_it_is_cut()
    {
        byte[] block = [.. Literal("x-plain", "readable"), .. Literal("authorization", "Bearer " + Token), .. Literal("x-last", "also-readable")];
        for (int cut = 1; cut < block.Length; cut++)
        {
            byte[] bytes = [.. Frame(1, 0, 1, block[..cut]), .. Frame(9, 4, 1, block[cut..])];
            string all = string.Join('\n', Shown(bytes));

            Assert.True(!all.Contains("SYNTH") && !all.Contains("TOKEN"), $"cut at {cut}: {all}");
            Assert.Contains("readable", all);
            Assert.Contains("also-readable", all);
            Assert.Contains($"{block.Length - cut} more bytes of the header block", all);
            Assert.Contains(Token, string.Join('\n', Shown(bytes, includeSecrets: true)));
        }
    }

    [Fact]
    public void A_piece_whose_start_was_not_seen_is_not_shown()
    {
        string shown = Assert.Single(Shown(Frame(9, 4, 1, Encoding.ASCII.GetBytes(Token))));
        Assert.DoesNotContain("SYNTH", shown);
        Assert.Contains($"{Token.Length} bytes of a header block whose start is not here", shown);
    }

    [Fact]
    public void A_block_of_another_stream_does_not_go_on_with_this_one()
    {
        var shown = Shown([.. Frame(1, 4, 1, Literal("x-plain", "readable")), .. Frame(9, 4, 3, Encoding.ASCII.GetBytes(Token))]);
        Assert.Contains("readable", shown[0]);
        Assert.Contains("whose start is not here", shown[1]);
    }

    [Fact]
    public void A_value_whose_name_is_compressed_is_hidden_because_it_may_be_any_header()
    {
        // "x-auth" in HPACK's Huffman code, then a value that is not compressed.
        byte[] name = [0xF2, 0xB1, 0x1A, 0xA9, 0x9F];
        byte[] block = [0, (byte)(0x80 | name.Length), .. name, (byte)Token.Length, .. Encoding.ASCII.GetBytes(Token), .. Literal("x-plain", "readable")];
        string shown = Assert.Single(Shown(Frame(1, 4, 1, block)));

        Assert.DoesNotContain("SYNTH", shown);
        Assert.Contains("(redacted)", shown);
        Assert.Contains("readable", shown);
    }

    [Fact]
    public void Nor_is_a_token_in_an_address()
    {
        byte[] block = [.. Literal(":path", "/items?token=" + Token), .. Literal("referer", "https://a.test/?api_key=" + Token), .. Literal("x-last", "also-readable")];
        Assert.DoesNotContain("SYNTH", string.Join('\n', Shown(Frame(1, 4, 1, block))));
        for (int cut = 1; cut < block.Length; cut++)
        {
            byte[] bytes = [.. Frame(1, 0, 1, block[..cut]), .. Frame(9, 4, 1, block[cut..])];
            string all = string.Join('\n', Shown(bytes));
            Assert.True(!all.Contains("SYNTH") && !all.Contains("TOKEN"), $"cut at {cut}: {all}");
            Assert.Contains("also-readable", all);
            Assert.Contains("/items?token=" + Token, string.Join('\n', Shown(bytes, includeSecrets: true)));
        }
    }
}
