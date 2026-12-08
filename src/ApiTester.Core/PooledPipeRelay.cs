using System.Buffers;
using System.IO.Pipelines;

namespace ApiTester.Core;

/// <summary>Zero-copy streaming relay using <see cref="Pipe"/> and <see cref="ArrayPool{T}"/> so
/// multi-gigabyte uploads, downloads, and gateway relays stay flat in RAM without LOH allocations.</summary>
public static class PooledPipeRelay
{
    public const int DefaultBufferSize = 65_536;

    /// <summary>Stream <paramref name="source"/> to <paramref name="destination"/> concurrently through
    /// a bounded <see cref="Pipe"/> with backpressure, returning the total byte count copied.</summary>
    public static async Task<long> CopyAsync(Stream source, Stream destination, CancellationToken ct = default, int bufferSize = DefaultBufferSize)
    {
        var pipe = new Pipe(new PipeOptions(
            pauseWriterThreshold: bufferSize * 4,
            resumeWriterThreshold: bufferSize * 2,
            minimumSegmentSize: bufferSize,
            useSynchronizationContext: false));

        long totalBytes = 0;

        async Task FillAsync()
        {
            Exception? error = null;
            try
            {
                while (true)
                {
                    Memory<byte> memory = pipe.Writer.GetMemory(bufferSize);
                    int read = await source.ReadAsync(memory, ct).ConfigureAwait(false);
                    if (read == 0) break;
                    pipe.Writer.Advance(read);
                    var flush = await pipe.Writer.FlushAsync(ct).ConfigureAwait(false);
                    if (flush.IsCompleted) break;
                }
            }
            catch (Exception ex) { error = ex; }
            finally { await pipe.Writer.CompleteAsync(error).ConfigureAwait(false); }
        }

        async Task DrainAsync()
        {
            Exception? error = null;
            try
            {
                while (true)
                {
                    ReadResult result = await pipe.Reader.ReadAsync(ct).ConfigureAwait(false);
                    ReadOnlySequence<byte> buffer = result.Buffer;
                    foreach (var segment in buffer)
                    {
                        if (segment.IsEmpty) continue;
                        await destination.WriteAsync(segment, ct).ConfigureAwait(false);
                        totalBytes += segment.Length;
                    }
                    pipe.Reader.AdvanceTo(buffer.End);
                    if (result.IsCompleted) break;
                }
            }
            catch (Exception ex) { error = ex; }
            finally { await pipe.Reader.CompleteAsync(error).ConfigureAwait(false); }
        }

        await Task.WhenAll(FillAsync(), DrainAsync()).ConfigureAwait(false);
        return totalBytes;
    }
}
