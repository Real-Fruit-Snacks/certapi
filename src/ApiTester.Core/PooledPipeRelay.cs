using System.Buffers;
using System.IO.Pipelines;
using System.Runtime.ExceptionServices;

namespace ApiTester.Core;

/// <summary>Zero-copy streaming relay using <see cref="Pipe"/> and <see cref="ArrayPool{T}"/> so
/// multi-gigabyte uploads, downloads, and gateway relays stay flat in RAM without LOH allocations.</summary>
public static class PooledPipeRelay
{
    public const int DefaultBufferSize = 65_536;

    /// <summary>Stream <paramref name="source"/> to <paramref name="destination"/> concurrently through
    /// a bounded <see cref="Pipe"/> with backpressure, returning the total byte count copied.
    /// Any read, write, or cancellation failure aborts both sides and is rethrown.</summary>
    public static async Task<long> CopyAsync(
        Stream source,
        Stream destination,
        CancellationToken ct = default,
        int bufferSize = DefaultBufferSize)
    {
        var (bytes, _) = await CopyCoreAsync(source, destination, maxBytes: null, ct, bufferSize).ConfigureAwait(false);
        return bytes;
    }

    /// <summary>Stream at most <paramref name="maxBytes"/> from <paramref name="source"/> to
    /// <paramref name="destination"/>, reporting whether the source held additional bytes beyond the cap.</summary>
    public static Task<(long Bytes, bool Truncated)> CopyCappedAsync(
        Stream source,
        Stream destination,
        long maxBytes,
        CancellationToken ct = default,
        int bufferSize = DefaultBufferSize) =>
        CopyCoreAsync(source, destination, maxBytes: Math.Max(0, maxBytes), ct, bufferSize);

    private static async Task<(long Bytes, bool Truncated)> CopyCoreAsync(
        Stream source,
        Stream destination,
        long? maxBytes,
        CancellationToken ct,
        int bufferSize)
    {
        ct.ThrowIfCancellationRequested();

        var pipe = new Pipe(new PipeOptions(
            pauseWriterThreshold: bufferSize * 4,
            resumeWriterThreshold: bufferSize * 2,
            minimumSegmentSize: bufferSize,
            useSynchronizationContext: false));

        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var innerCt = linked.Token;

        long totalBytes = 0;
        bool truncated = false;
        Exception? fillError = null;
        Exception? drainError = null;

        async Task FillAsync()
        {
            long remaining = maxBytes ?? long.MaxValue;
            try
            {
                while (true)
                {
                    int toRequest = maxBytes is null || remaining >= bufferSize
                        ? bufferSize
                        : (int)remaining + 1;
                    Memory<byte> memory = pipe.Writer.GetMemory(Math.Max(1, toRequest));
                    if (memory.Length > toRequest) memory = memory[..toRequest];
                    int read = await source.ReadAsync(memory, innerCt).ConfigureAwait(false);
                    if (read == 0) break;

                    if (maxBytes is not null && read > remaining)
                    {
                        int keep = (int)remaining;
                        if (keep > 0)
                        {
                            pipe.Writer.Advance(keep);
                            await pipe.Writer.FlushAsync(innerCt).ConfigureAwait(false);
                        }
                        truncated = true;
                        break;
                    }

                    remaining -= read;
                    pipe.Writer.Advance(read);
                    var flush = await pipe.Writer.FlushAsync(innerCt).ConfigureAwait(false);
                    if (flush.IsCompleted) break;
                }
            }
            catch (Exception ex)
            {
                fillError = ex;
                try { linked.Cancel(); } catch { }
            }
            finally
            {
                await pipe.Writer.CompleteAsync(fillError).ConfigureAwait(false);
            }
        }

        async Task DrainAsync()
        {
            try
            {
                while (true)
                {
                    ReadResult result = await pipe.Reader.ReadAsync(innerCt).ConfigureAwait(false);
                    ReadOnlySequence<byte> buffer = result.Buffer;
                    foreach (var segment in buffer)
                    {
                        if (segment.IsEmpty) continue;
                        await destination.WriteAsync(segment, innerCt).ConfigureAwait(false);
                        totalBytes += segment.Length;
                    }
                    pipe.Reader.AdvanceTo(buffer.End);
                    if (result.IsCompleted) break;
                }
            }
            catch (Exception ex)
            {
                drainError = ex;
                try { linked.Cancel(); } catch { }
            }
            finally
            {
                await pipe.Reader.CompleteAsync(drainError).ConfigureAwait(false);
            }
        }

        await Task.WhenAll(FillAsync(), DrainAsync()).ConfigureAwait(false);

        if (ct.IsCancellationRequested)
            throw new OperationCanceledException(ct);

        Exception? root = (fillError is not null && fillError is not OperationCanceledException) ? fillError
            : (drainError is not null && drainError is not OperationCanceledException) ? drainError
            : fillError ?? drainError;

        if (root is not null)
            ExceptionDispatchInfo.Capture(root).Throw();

        return (totalBytes, truncated);
    }
}
