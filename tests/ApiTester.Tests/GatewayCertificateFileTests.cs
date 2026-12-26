using System.IO;
using ApiTester.Core;
using ApiTester.Tests.Servers;

namespace ApiTester.Tests;

/// <summary>Another program that has the gateway's key file open for a moment (a virus scanner, a
/// backup) is waited for.</summary>
public class GatewayCertificateFileTests
{
    /// <summary>Holds the file, and lets go of it once somebody has had time to run into that. On a thread of its own:
    /// the pool of a busy machine can take longer than anyone waits for the file.</summary>
    private static Task HoldAsync(string path, FileShare share)
    {
        var held = new FileStream(path, FileMode.Open, FileAccess.Read, share);
        return Task.Factory.StartNew(() => { Thread.Sleep(300); held.Dispose(); }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
    }

    [Fact]
    public async Task A_key_file_somebody_reads_is_replaced_when_they_are_done()
    {
        using var dir = new Folder();
        string path = dir.At("gateway.pfx");
        GatewayCertificate.WritePfx(path, [1, 2, 3]);

        var released = HoldAsync(path, FileShare.Read);
        GatewayCertificate.WritePfx(path, [4, 5, 6]);

        await released;
        Assert.Equal(new byte[] { 4, 5, 6 }, GatewayCertificate.ReadPfx(path));
        Assert.Equal([path], Directory.GetFiles(Path.GetDirectoryName(path)!));
    }

    [Fact]
    public async Task A_key_file_nobody_else_may_read_for_a_moment_is_not_replaced_by_a_new_certificate()
    {
        using var dir = new Folder();
        string folder = Path.GetDirectoryName(dir.At("gateway.pfx"))!;
        using var first = GatewayCertificate.LoadOrCreate(folder);

        var released = HoldAsync(dir.At("gateway.pfx"), FileShare.None);
        using var second = GatewayCertificate.LoadOrCreate(folder);

        await released;
        Assert.Equal(first.Thumbprint, second.Thumbprint);
    }

    [Fact]
    public async Task A_certificate_file_somebody_reads_gets_the_new_certificate_when_they_are_done()
    {
        using var dir = new Folder();
        string folder = Path.GetDirectoryName(dir.At("gateway.pfx"))!, cer = dir.At("gateway.cer");
        using (GatewayCertificate.LoadOrCreate(folder)) { }
        File.Delete(dir.At("gateway.pfx"));

        var released = HoldAsync(cer, FileShare.Read);
        using var made = GatewayCertificate.LoadOrCreate(folder);

        await released;
        Assert.Equal(made.RawData, File.ReadAllBytes(cer));
    }
}
