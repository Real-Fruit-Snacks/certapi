using System.Xml.Linq;
using ApiTester.Core;

namespace ApiTester.Tests;

/// <summary>The SOAP body made from a WSDL is XML, whatever characters its namespaces have.</summary>
public class WsdlNamespaceTests
{
    private const string Own = "urn:a?x=1&y=2", Types = "urn:types?a=\"1\"&b=<2>";

    private static string Wsdl(string style, string part, string body = "") => $"""
        <definitions xmlns="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" xmlns:xsd="http://www.w3.org/2001/XMLSchema"
            xmlns:t="{Escaped(Own)}" xmlns:e="{Escaped(Types)}" targetNamespace="{Escaped(Own)}">
          <message name="m"><part name="p" {part}/></message>
          <portType name="pt"><operation name="GetQuote"><input message="t:m"/></operation></portType>
          <binding name="b" type="t:pt"><soap:binding style="{style}" transport="http://schemas.xmlsoap.org/soap/http"/>
            <operation name="GetQuote"><soap:operation soapAction="x"/><input><soap:body use="literal" {body}/></input></operation></binding>
          <service name="s"><port name="p" binding="t:b"><soap:address location="http://a.example/s"/></port></service>
        </definitions>
        """;

    private static string Escaped(string text) => System.Security.SecurityElement.Escape(text);

    private static XElement InBody(string wsdl)
    {
        IEnumerable<CollectionNode> All(CollectionNode n) => n.Children.SelectMany(All).Prepend(n);
        var request = Assert.Single(All(WsdlImport.Parse(wsdl).Root), n => n.Request is not null).Request!;
        XNamespace soap = "http://schemas.xmlsoap.org/soap/envelope/";
        return Assert.Single(XDocument.Parse(request.Body!).Root!.Element(soap + "Body")!.Elements());
    }

    [Fact]
    public void An_operation_named_in_the_namespace_of_the_WSDL() =>
        Assert.Equal(XName.Get("GetQuote", Own), InBody(Wsdl("rpc", "type=\"xsd:string\"")).Name);

    [Fact]
    public void An_operation_named_in_a_namespace_of_its_own() =>
        Assert.Equal(XName.Get("GetQuote", Types), InBody(Wsdl("rpc", "type=\"xsd:string\"", $"namespace=\"{Escaped(Types)}\"")).Name);

    [Theory]
    [InlineData("t", Own)]
    [InlineData("e", Types)]
    public void An_element_of_a_schema(string prefix, string ns) =>
        Assert.Equal(XName.Get("Quote", ns), InBody(Wsdl("document", $"element=\"{prefix}:Quote\"")).Name);
}
