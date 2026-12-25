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
        ReleaseProvenance.Covers(Encoding.UTF8.GetBytes(answer), name, version, sha, Signer.Authorities);

    /// <summary>GitHub's real answer for the certapi.exe of 4.0.1, against the real Sigstore authority.</summary>
    [Fact]
    public void The_provenance_of_a_published_release_is_valid()
    {
        byte[] answer = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Data", "certapi-4.0.1.attestations.json"));
        Assert.True(ReleaseProvenance.Covers(answer, "certapi.exe", "4.0.1", Sha));
        Assert.True(ReleaseProvenance.Covers(answer, "msquic.dll", "4.0.1", "5048afe18f0269735b89913785eee8bc4b33f43dc6341e5a639f30fdae18fcee"));
        Assert.False(ReleaseProvenance.Covers(answer, "certapi.exe", "4.0.1", new string('0', 64)));
        Assert.False(ReleaseProvenance.Covers(answer, "certapi.exe", "4.0.2", Sha));
        Assert.False(ReleaseProvenance.Covers(answer, "certapi.exe", "4.0.1", Sha, Signer.Authorities));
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
}
