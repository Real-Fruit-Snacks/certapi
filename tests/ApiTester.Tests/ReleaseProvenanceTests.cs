using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>Signs build provenance as a GitHub workflow does through Sigstore, with an authority of its
/// own. Its keys are in memory only.</summary>
internal sealed class ProvenanceSigner
{
    public const string ReleaseWorkflow = "https://github.com/Real-Fruit-Snacks/certapi/.github/workflows/release.yml@refs/heads/main";
    private static readonly DateTimeOffset Then = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly X500DistinguishedName _name = new("CN=certapi test authority");

    public X509Certificate2Collection Authorities { get; }

    public ProvenanceSigner()
    {
        var root = new CertificateRequest(_name, _key, HashAlgorithmName.SHA256);
        root.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        Authorities = [root.Create(_name, X509SignatureGenerator.CreateForECDsa(_key), Then, Then.AddYears(10), [1])];
    }

    /// <summary>GitHub's answer for a digest: one statement about these files (name and SHA-256).</summary>
    public string Answer(IEnumerable<(string Name, string Sha256)> files, string workflow = ReleaseWorkflow,
                         string issuer = "https://token.actions.githubusercontent.com", Func<byte[], byte[]>? afterSigning = null)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(new X500DistinguishedName(""), key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.3")], false));
        request.CertificateExtensions.Add(Text("1.3.6.1.4.1.57264.1.8", issuer));
        request.CertificateExtensions.Add(Text("1.3.6.1.4.1.57264.1.9", workflow));
        using var signer = request.Create(_name, X509SignatureGenerator.CreateForECDsa(_key), Then.AddDays(1), Then.AddDays(1).AddMinutes(10), [2]);

        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(new
        {
            predicateType = "https://slsa.dev/provenance/v1",
            subject = files.Select(f => new { name = f.Name, digest = new { sha256 = f.Sha256 } }),
        });
        const string type = "application/vnd.in-toto+json";
        byte[] signature = key.SignData([.. Encoding.UTF8.GetBytes($"DSSEv1 {type.Length} {type} {payload.Length} "), .. payload],
                                        HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        return JsonSerializer.Serialize(new
        {
            attestations = new[]
            {
                new
                {
                    bundle = new
                    {
                        verificationMaterial = new { certificate = new { rawBytes = signer.RawData } },
                        dsseEnvelope = new { payloadType = type, payload = afterSigning?.Invoke(payload) ?? payload, signatures = new[] { new { sig = signature } } },
                    },
                },
            },
        });
    }

    /// <summary>The same answer in GitHub's other form: no statement, but the address of a compressed file with it.</summary>
    public static (string Answer, byte[] File) InAFile(string answer, string address)
    {
        using var doc = JsonDocument.Parse(answer);
        byte[] bundle = Encoding.UTF8.GetBytes(doc.RootElement.GetProperty("attestations")[0].GetProperty("bundle").GetRawText());
        return (JsonSerializer.Serialize(new { attestations = new[] { new { bundle = (object?)null, bundle_url = address } } }), Pack(bundle));
    }

    /// <summary>Snappy's format without any compression: the length, then all of it as one literal.</summary>
    public static byte[] Pack(byte[] data)
    {
        int last = data.Length - 1;
        return [(byte)(data.Length & 127 | 128), (byte)(data.Length >> 7 & 127 | 128), (byte)(data.Length >> 14),
                61 << 2, (byte)last, (byte)(last >> 8), .. data];
    }

    private static X509Extension Text(string oid, string value)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.WriteCharacterString(UniversalTagNumber.UTF8String, value);
        return new X509Extension(oid, writer.Encode(), critical: false);
    }
}

public class ReleaseProvenanceTests
{
    private const string Sha = "290d20361e7657a73f066b12d6556386a77d978901fcb201d63ae0e6abdbc033";
    private static readonly ProvenanceSigner Signer = new();
    private static readonly (string, string)[] Files = [("certapi.exe", Sha), ("certapi-9.0.0.cdx.json", new string('a', 64))];

    private static bool Covers(string answer, string name = "certapi.exe", string version = "9.0.0", string sha = Sha) =>
        Covers(Encoding.UTF8.GetBytes(answer), name, version, sha, Signer.Authorities);

    private static bool Covers(byte[] answer, string name, string version, string sha, X509Certificate2Collection? authorities = null, byte[]? file = null)
    {
        try
        {
            return ReleaseProvenance.CoversAsync(answer, name, version, sha, _ => Task.FromResult(file ?? throw new InvalidDataException()), authorities)
                .GetAwaiter().GetResult();
        }
        catch (InvalidDataException) { return false; }   // what is said about it then: UpdateCommandTests
    }

    private static byte[] Data(string name) => File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Data", name));

    /// <summary>A statement signed on another branch does not count, so a release staged or attested there
    /// would be refused by every installed copy.</summary>
    [Theory]
    [InlineData("release.yml")]
    [InlineData("attest-release.yml")]
    public void The_workflows_that_sign_run_only_from_main(string workflow)
    {
        Assert.True(Covers(Signer.Answer(Files, ProvenanceSigner.ReleaseWorkflow.Replace("release.yml", workflow))));
        if (ChangelogTests.FindRepoFile($".github/workflows/{workflow}") is not { } path) return;
        string text = File.ReadAllText(path).ReplaceLineEndings("\n");
        string firstStep = text[text.IndexOf("    steps:\n")..].Split("\n      - ")[1];
        Assert.Contains("if: github.ref != 'refs/heads/main'", firstStep);
        Assert.Contains("exit 1", firstStep);
    }

    /// <summary>GitHub's real answer for the certapi.exe of 4.0.1, against the real Sigstore authority: with
    /// the statement in it, and with only the address of the compressed file GitHub keeps.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void The_provenance_of_a_published_release_is_valid(bool inAFile)
    {
        byte[] answer = inAFile ? """{"attestations":[{"repository_id":1457271359,"bundle_url":"https://example.invalid/","bundle":null}]}"""u8.ToArray()
                                : Data("certapi-4.0.1.attestations.json");
        byte[]? file = inAFile ? Data("certapi-4.0.1.bundle.json.sn") : null;
        Assert.True(Covers(answer, "certapi.exe", "4.0.1", Sha, file: file));
        Assert.True(Covers(answer, "msquic.dll", "4.0.1", "5048afe18f0269735b89913785eee8bc4b33f43dc6341e5a639f30fdae18fcee", file: file));
        Assert.False(Covers(answer, "certapi.exe", "4.0.1", new string('0', 64), file: file));
        Assert.False(Covers(answer, "certapi.exe", "4.0.2", Sha, file: file));
        Assert.False(Covers(answer, "certapi.exe", "4.0.1", Sha, Signer.Authorities, file));
    }

    [Theory]
    [InlineData("09-08-61-62-63-09-03", "abcabcabc")]                    // a copy that reaches into itself
    [InlineData("09-08-61-62-63-16-03-00", "abcabcabc")]                 // the same with a longer distance
    [InlineData("09-08-61-62-63-17-03-00-00-00", "abcabcabc")]
    [InlineData("03-F0-02-61-62-63", "abc")]                             // the length in a byte of its own
    [InlineData("00", "")]
    public void Every_kind_of_piece_is_unpacked(string packed, string text) =>
        Assert.Equal(text, Encoding.ASCII.GetString(ReleaseProvenance.Unpack(Convert.FromHexString(packed.Replace("-", "")))));

    [Theory]
    [InlineData("")]
    [InlineData("80-80-80-80-80-00")]                 // a length without an end
    [InlineData("81-80-40")]                          // one byte over the limit
    [InlineData("FF-FF-FF-FF-0F")]                    // 4 GB
    [InlineData("03")]                                // nothing after the length
    [InlineData("03-08-61-62")]                       // fewer bytes than it says
    [InlineData("03-F4-02")]                          // half a length
    [InlineData("03-FC-FF-FF-FF-FF-61")]              // 4 GB again
    [InlineData("02-08-61-62-63")]                    // more than the length
    [InlineData("04-08-61-62-63")]                    // less than the length
    [InlineData("09-08-61-62-63-09-00")]              // a copy from nowhere
    [InlineData("09-08-61-62-63-09-04")]              // from before the start
    [InlineData("09-08-61-62-63-17-FF-FF-FF-FF")]
    [InlineData("08-08-61-62-63-09-03")]              // past the end
    public void A_broken_file_is_refused(string packed) =>
        Assert.Throws<InvalidDataException>(() => ReleaseProvenance.Unpack(Convert.FromHexString(packed.Replace("-", ""))));

    [Fact]
    public void A_file_one_byte_over_the_limit_is_refused()
    {
        byte[] most = new byte[ReleaseProvenance.MaxStatementBytes];
        byte[] Pack(int length) => [(byte)(length & 127 | 128), (byte)(length >> 7 & 127 | 128), (byte)(length >> 14), 62 << 2,
                                    (byte)(length - 1), (byte)(length - 1 >> 8), (byte)(length - 1 >> 16), .. new byte[length]];
        Assert.Equal(most, ReleaseProvenance.Unpack(Pack(most.Length)));
        Assert.Throws<InvalidDataException>(() => ReleaseProvenance.Unpack(Pack(most.Length + 1)));
    }

    [Fact]
    public void A_statement_of_the_release_workflow_counts_only_for_its_own_files_and_version()
    {
        string answer = Signer.Answer(Files);
        Assert.True(Covers(answer));
        Assert.True(Covers(Signer.Answer(Files, ProvenanceSigner.ReleaseWorkflow.Replace("release.yml", "attest-release.yml"))));
        Assert.False(Covers(answer, sha: new string('0', 64)));
        Assert.False(Covers(answer, name: "msquic.dll"));
        Assert.False(Covers(answer, version: "9.0.1"));   // an old release's file under a new tag
    }

    [Theory]
    [InlineData("https://github.com/Real-Fruit-Snacks/certapi/.github/workflows/release.yml@refs/heads/other")]
    [InlineData("https://github.com/Real-Fruit-Snacks/certapi/.github/workflows/ci.yml@refs/heads/main")]
    [InlineData("https://github.com/someone/certapi/.github/workflows/release.yml@refs/heads/main")]
    public void Another_workflow_branch_or_repository_does_not_count(string workflow) =>
        Assert.False(Covers(Signer.Answer(Files, workflow)));

    [Fact]
    public void Another_issuer_or_authority_or_a_changed_statement_does_not_count()
    {
        Assert.False(Covers(Signer.Answer(Files, issuer: "https://accounts.example.com")));
        Assert.False(Covers(new ProvenanceSigner().Answer(Files)));   // the same names, another key
        string other = new('b', 64);
        Assert.False(Covers(Signer.Answer(Files, afterSigning: p => Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(p).Replace(Sha, other))), sha: other));
    }

    [Theory]
    [InlineData("")]
    [InlineData("[]")]
    [InlineData("{}")]
    [InlineData("""{"attestations":[]}""")]
    [InlineData("""{"attestations":[null,{"bundle":null},{"bundle":{"verificationMaterial":{"certificate":{"rawBytes":"AAAA"}}}}]}""")]
    public void An_answer_without_a_sound_statement_does_not_count(string answer) => Assert.False(Covers(answer));

    [Fact]
    public void A_sound_statement_counts_after_a_broken_one()
    {
        string answer = Signer.Answer(Files);
        Assert.True(Covers(answer.Replace("""{"attestations":[""", """{"attestations":[{"bundle":{}},""")));
    }

    [Fact]
    public void A_sound_statement_counts_after_one_without_a_signature()
    {
        var answer = System.Text.Json.Nodes.JsonNode.Parse(Signer.Answer(Files))!;
        var unsigned = answer["attestations"]![0]!.DeepClone();
        unsigned["bundle"]!["dsseEnvelope"]!["signatures"] = new System.Text.Json.Nodes.JsonArray();
        answer["attestations"]!.AsArray().Insert(0, unsigned);
        Assert.True(Covers(answer.ToJsonString()));
    }

    [Fact]
    public async Task A_statement_GitHub_does_not_send_matters_only_when_no_other_counts()
    {
        var outage = new ReleaseUpdateException(ReleaseProblem.Unreachable, "503");
        Task<bool> Check(string answer) => ReleaseProvenance.CoversAsync(
            Encoding.UTF8.GetBytes(answer.Replace("""{"attestations":[""", """{"attestations":[{"bundle_url":"https://example.invalid/"},""")),
            "certapi.exe", "9.0.0", Sha, _ => throw outage, Signer.Authorities);
        Assert.True(await Check(Signer.Answer(Files)));
        Assert.Same(outage, await Assert.ThrowsAsync<ReleaseUpdateException>(() => Check(Signer.Answer(Files, issuer: "https://accounts.example.com"))));
    }
}
