using System.Security.Cryptography;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>The ASN.1 view is something people paste into a ticket, so it says how a private key is built and
/// not what is in it.</summary>
public class PrivateKeyInspectionTests
{
    /// <summary>Keys generated here and never stored anywhere, with the numbers that must not be shown.</summary>
    public static TheoryData<string, byte[], byte[][]> Keys()
    {
        var data = new TheoryData<string, byte[], byte[][]>();
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] d = ec.ExportParameters(true).D!;
        data.Add("EC PRIVATE KEY", ec.ExportECPrivateKey(), [d]);
        data.Add("PRIVATE KEY", ec.ExportPkcs8PrivateKey(), [d]);
        using var rsa = RSA.Create(1024);
        var r = rsa.ExportParameters(true);
        byte[][] numbers = [r.D!, r.P!, r.Q!, r.DP!, r.DQ!, r.InverseQ!];
        data.Add("RSA PRIVATE KEY", rsa.ExportRSAPrivateKey(), numbers);
        data.Add("PRIVATE KEY", rsa.ExportPkcs8PrivateKey(), numbers);
        // PKCS#8 for Ed25519 (RFC 8410): the key is an OCTET STRING in an OCTET STRING.
        data.Add("PRIVATE KEY", Convert.FromHexString("302e020100300506032b657004220420d4ee72dbf913584ad5b6d8f1f769f8ad3afe7c28cbf1d4fbe097a88f44755842"),
            [Convert.FromHexString("d4ee72dbf913584ad5b6d8f1f769f8ad3afe7c28cbf1d4fbe097a88f44755842")]);
        return data;
    }

    private static string Pem(string label, byte[] der) => new(PemEncoding.Write(label, der));

    [Theory]
    [MemberData(nameof(Keys))]
    public void A_private_key_is_shown_by_its_lengths_only(string label, byte[] der, byte[][] numbers)
    {
        byte[] wrapped = [0x30, 0x82, (byte)(der.Length >> 8), (byte)der.Length, .. der];
        foreach (var result in new[]
                 {
                     AuthTokenInspector.InspectText(Pem(label, der)),
                     AuthTokenInspector.InspectText(Pem(label, der), "asn1"),
                     AuthTokenInspector.InspectText(Pem("SOMETHING ELSE", der)),
                     AuthTokenInspector.InspectText(Convert.ToBase64String(der)),
                     AuthTokenInspector.InspectText(Convert.ToBase64String(wrapped), "asn1"),
                 })
        {
            string shown = AuthTokenInspector.FormatText(result) + AuthTokenInspector.SerializeJson(result);
            foreach (byte[] number in numbers)
                for (int i = 0; i + 3 <= 16; i++)
                    Assert.DoesNotContain(Convert.ToHexString(number, i, 3), shown);
            Assert.Contains(result.Warnings, w => w.StartsWith("Input is a private key", StringComparison.Ordinal));
            Assert.Contains("OCTET STRING (", label == "RSA PRIVATE KEY" ? "OCTET STRING (" : shown);
        }
    }

    [Fact]
    public void What_is_no_private_key_is_shown_as_before()
    {
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var rsa = RSA.Create(1024);
        byte[] serial = Convert.FromHexString("300C020101020101020900C0FFEE0012345678");   // a SEQUENCE of three numbers
        serial[1] = (byte)(serial.Length - 2);

        foreach (string text in new[] { Pem("PUBLIC KEY", ec.ExportSubjectPublicKeyInfo()), Pem("RSA PUBLIC KEY", rsa.ExportRSAPublicKey()) })
            Assert.DoesNotContain(AuthTokenInspector.InspectText(text).Warnings, w => w.Contains("private key"));
        string modulus = Convert.ToHexString(rsa.ExportParameters(false).Modulus!, 0, 7);
        Assert.Contains(modulus, AuthTokenInspector.FormatText(AuthTokenInspector.InspectText(Pem("RSA PUBLIC KEY", rsa.ExportRSAPublicKey()))));
        Assert.Contains("C0FFEE00123456", AuthTokenInspector.FormatText(AuthTokenInspector.InspectText(Convert.ToBase64String(serial), "asn1")));
        Assert.Contains("OCTET STRING (4 B): DEADBEEF", AuthTokenInspector.FormatText(AuthTokenInspector.InspectText(Convert.ToBase64String(Convert.FromHexString("30060404DEADBEEF")), "asn1")));
    }
}
