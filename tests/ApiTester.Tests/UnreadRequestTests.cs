using System.IO;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>What is left of a refused request is read for as long as it comes.</summary>
public sealed class UnreadRequestTests
{
    /// <summary>Gives a byte every 100 ms, and says when it was asked for one last.</summary>
    private sealed class Slow(int bytes) : MemoryStream
    {
        public int Left = bytes;

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (Left == 0) return 0;
            await Task.Delay(100, cancellationToken);
            Left--;
            return 1;
        }
    }

    /// <summary>A second without a byte ends it, and not a second in all.</summary>
    [Fact]
    public async Task Each_byte_gives_the_caller_another_second()
    {
        using var slow = new Slow(15);
        await UnreadRequest.DropAsync(slow, CancellationToken.None, unread: 15);
        Assert.Equal(0, slow.Left);
    }
}
