using System.IO;
using System.Text;
using ApiTester.Core;
using static ApiTester.Tests.StreamsKit;

namespace ApiTester.Tests;

/// <summary>An event stream's lines may end with CR, LF or both.</summary>
public sealed class EventStreamLineTests
{
    /// <summary>The first event must be printed while the stream stays open and silent after it.</summary>
    [Theory]
    [InlineData("sse", "\r")]
    [InlineData("sse", "\n")]
    [InlineData("sse", "\r\n")]
    [InlineData("graphql", "\r")]
    public void An_event_is_shown_as_soon_as_it_is_complete(string command, string end)
    {
        using var server = new Peer(async (stream, ct) =>
        {
            await HeadAsync(stream, ct);
            await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: a1{end}{end}"), ct);
            await DrainAsync(stream, ct);
        });
        var r = command == "sse"
            ? Run(5, "sse", server.Http(), "--max-events", "1")
            : Run(5, "graphql", "subscribe", server.Http(), "subscription{t}", "--max-events", "1");
        Assert.Contains("a1", r.Out);
        Assert.Equal(0, r.Code);
    }

    [Fact]
    public async Task Lines_are_split_the_same_wherever_the_text_is_cut()
    {
        const string Text = "a\r\nb\rc\n\r\n\r\rd\n\ne";
        for (int size = 1; size <= Text.Length; size++)
        {
            using var reader = new StreamReader(new Pieces(Encoding.UTF8.GetBytes(Text), size));
            var lines = new EventStreamLines();
            var read = new List<string>();
            while (true)
            {
                string? line;
                while (!lines.Next(out line)) lines.Take(await reader.ReadAsync(lines.Buffer.AsMemory()));
                if (line is null) break;
                read.Add(line);
            }
            Assert.Equal(["a", "b", "c", "", "", "", "d", "", "e"], read);
        }
    }

    /// <summary>Gives at most <paramref name="size"/> bytes at a time, as a network does.</summary>
    private sealed class Pieces(byte[] bytes, int size) : MemoryStream(bytes)
    {
        public override int Read(byte[] buffer, int offset, int count) => base.Read(buffer, offset, Math.Min(count, size));
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            base.ReadAsync(buffer[..Math.Min(buffer.Length, size)], cancellationToken);
    }
}
