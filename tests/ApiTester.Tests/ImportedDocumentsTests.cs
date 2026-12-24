using System.IO;
using System.Security.Cryptography.X509Certificates;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>Documents other programs write, in the shapes those programs use.</summary>
public sealed class ImportedDocumentsTests
{
    [Theory]
    [InlineData("""{"$ref":"#/components/responses/Pet"}""", true)]
    [InlineData("""{"description":"","content":{"*/*":{"schema":{"$ref":"#/components/schemas/Pet"}}}}""", true)]
    [InlineData("""{"description":"","content":{"*/*":{"schema":{"type":"array","items":{"$ref":"#/components/schemas/Pet"}}}}}""", true)]
    [InlineData("""{"description":"","content":{"*/*":{"schema":{"type":"string"}}}}""", false)]
    [InlineData("""{"description":"","content":{"text/plain":{"schema":{"type":"string"}}}}""", false)]
    public void A_documented_answer_is_checked_however_the_document_writes_it(string response, bool withSchema)
    {
        var parsed = OpenApiImporter.Parse("""
            {"openapi":"3.0.0","info":{"title":"t","version":"1"},"servers":[{"url":"https://api.example"}],
             "paths":{"/pet":{"get":{"responses":{"200":@RESPONSE@}}}},
             "components":{
               "responses":{"Pet":{"description":"","content":{"application/json":{"schema":{"$ref":"#/components/schemas/Pet"}}}}},
               "schemas":{"Pet":{"type":"object","required":["name"],"properties":{"name":{"type":"string"}}}}}}
            """.Replace("@RESPONSE@", response));
        var rules = parsed.Requests.Concat(parsed.Folders.SelectMany(f => f.Requests)).Single().Assertions;
        Assert.Contains(rules, a => a.Target == AssertTarget.Status && a.Value == "200");
        var schema = rules.SingleOrDefault(a => a.Op == AssertOp.MatchesSchema);
        Assert.Equal(withSchema, schema is not null);
        if (withSchema) Assert.Contains("name", schema!.Value);
    }

    [Fact]
    public void An_rpc_operation_is_in_the_namespace_its_binding_gives()
    {
        const string wsdl = """
            <definitions xmlns="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
                         xmlns:tns="urn:wsdl" xmlns:xsd="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:wsdl">
              <message name="In"><part name="id" type="xsd:string"/></message>
              <portType name="P"><operation name="Get"><input message="tns:In"/></operation><operation name="Same"><input message="tns:In"/></operation></portType>
              <binding name="B" type="tns:P"><soap:binding style="rpc" transport="http://schemas.xmlsoap.org/soap/http"/>
                <operation name="Get"><soap:operation soapAction=""/><input><soap:body use="literal" namespace="urn:service?a=1&amp;b=2"/></input></operation>
                <operation name="Same"><soap:operation soapAction=""/><input><soap:body use="literal" namespace="urn:wsdl"/></input></operation></binding>
              <service name="S"><port name="Port" binding="tns:B"><soap:address location="https://api.example/s"/></port></service>
            </definitions>
            """;
        var requests = WsdlImport.Parse(wsdl).Root.Children.Single().Children;
        string Wrapper(string name)
        {
            var xml = System.Xml.Linq.XDocument.Parse(requests.Single(r => r.Name == name).Request!.Body!);
            var body = xml.Root!.Elements().Single(e => e.Name.LocalName == "Body");
            return body.Elements().Single().Name.ToString() + " " + body.Elements().Single().Elements().Single().Name;
        }
        Assert.Equal("{urn:service?a=1&b=2}Get id", Wrapper("Get"));
        Assert.Equal("{urn:wsdl}Same id", Wrapper("Same"));
    }

    [Fact]
    public void An_operation_without_a_name_is_shown_with_its_method_once()
    {
        var report = new DriftReport { LeftName = "a", RightName = "b" };
        report.Operations.Add(new DriftOperationResult { Name = "GET /users", Method = "GET", LeftStatus = 200, RightStatus = 200 });
        report.Operations.Add(new DriftOperationResult { Name = "getUsers", Method = "GET", LeftStatus = 200, RightStatus = 200 });
        foreach (string text in new[]
        {
            EnvironmentDriftRunner.FormatText(report), EnvironmentDriftRunner.RenderJUnit(report, DriftFailThreshold.Breaking), EnvironmentDriftRunner.RenderHtmlReport(report)
        })
        {
            Assert.Contains("/users", text);
            Assert.Contains("getUsers", text);
            Assert.DoesNotMatch(@"GET\s+GET", text);
        }
    }

    [Fact]
    public void A_leaf_sent_without_its_issuer_is_not_called_self_signed()
    {
        using var ca = SelfSignedCertificateFactory.CreateCertificateAuthority("Unsent Issuer");
        using var leaf = SelfSignedCertificateFactory.CreateSignedCertificate("127.0.0.1", ca, true, false, ipAddresses: [System.Net.IPAddress.Loopback]);
        using var server = StreamsKit.Peer.Http("text/plain", "ok", tls: leaf);
        using var folder = new CliFolder();
        var r = folder.Run("trust", "add", "127.0.0.1", "--from-url", server.Http().Replace("http:", "https:"), "--ca", "--no-config");
        Assert.NotEqual(0, r.Code);
        Assert.Contains("CN=Unsent Issuer", r.Err);
        Assert.DoesNotContain("self-signed", r.Err);
    }
}
