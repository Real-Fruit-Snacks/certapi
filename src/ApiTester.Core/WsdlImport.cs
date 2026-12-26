using System.Security;
using System.Xml;

namespace ApiTester.Core;

/// <summary>What a WSDL document parsed to: one saved request per operation, and warnings for
/// anything that could not be carried across faithfully.</summary>
public sealed record WsdlImportResult(CollectionNode Root, IReadOnlyList<string> Warnings);

/// <summary>Reads a WSDL 1.1 document (and the SOAP 1.2 binding variant) into saved requests — one
/// POST per operation, addressed at the port's endpoint, with the right content type and a SOAP
/// envelope skeleton naming the operation and its message parts.
/// <para><b>Deliberately minimal.</b> This gets a working SOAP request about ninety percent
/// written; it is not a WSDL toolchain. Types are NOT expanded from the schema: a part becomes a
/// commented placeholder naming its element or type, because generating a full instance document
/// from XML Schema — with its imports, restrictions, choices, and substitution groups — is a
/// different product. An external <c>xsd:import</c> or <c>wsdl:import</c> is named in a warning
/// rather than fetched: this parser never touches the network or the file system.</para></summary>
public static class WsdlImport
{
    private const string Wsdl = "http://schemas.xmlsoap.org/wsdl/";
    private const string Soap11 = "http://schemas.xmlsoap.org/wsdl/soap/";
    private const string Soap12 = "http://schemas.xmlsoap.org/wsdl/soap12/";
    private const string Xsd = "http://www.w3.org/2001/XMLSchema";

    /// <summary>Throws <see cref="FormatException"/> when the text is not a WSDL document at all;
    /// anything less total is a warning on the result instead.</summary>
    public static WsdlImportResult Parse(string xml)
    {
        Element? definitions;
        try { definitions = Read(xml); }
        catch (XmlException ex) { throw new FormatException("Not XML: " + ex.Message); }

        if (definitions is null || !definitions.Is(Wsdl, "definitions"))
            throw new FormatException(
                "Not a WSDL document: expected a <definitions> root in the WSDL 1.1 namespace " +
                "(http://schemas.xmlsoap.org/wsdl/).");

        var warnings = new List<string>();
        string targetNamespace = definitions.Attribute("targetNamespace") ?? "";

        // Anything the document points at but does not contain is named, never fetched: this parser
        // has no network and no file access, and silently importing half a contract would be worse
        // than saying which half is missing.
        foreach (var import in definitions.Descendants(Wsdl, "import"))
            if (import.Attribute("location") is { Length: > 0 } location)
                warnings.Add($"the document imports '{location}', which is not read — import that file too if its operations are missing.");
        foreach (var import in definitions.Descendants(Xsd, "import").Concat(definitions.Descendants(Xsd, "include")))
            if (import.Attribute("schemaLocation") is { Length: > 0 } location)
                warnings.Add($"the schema imports '{location}', which is not read — body placeholders for its types name the type only.");

        // portType operations carry the message names; bindings carry the SOAP action and style;
        // services carry the address. All three are needed, and each is keyed by qualified name.
        var portTypes = definitions.Elements(Wsdl, "portType")
            .ToDictionary(p => p.Attribute("name") ?? "", p => p, StringComparer.Ordinal);
        var messages = definitions.Elements(Wsdl, "message")
            .ToDictionary(m => m.Attribute("name") ?? "", m => m, StringComparer.Ordinal);
        var bindings = definitions.Elements(Wsdl, "binding").ToList();

        string serviceName = definitions.Elements(Wsdl, "service").FirstOrDefault()?.Attribute("name")
            ?? definitions.Attribute("name") ?? "WSDL import";
        var root = new CollectionNode { Name = serviceName, IsFolder = true };

        foreach (var service in definitions.Elements(Wsdl, "service"))
        foreach (var port in service.Elements(Wsdl, "port"))
        {
            string? bindingRef = Local(port.Attribute("binding"));
            var binding = bindings.FirstOrDefault(b => b.Attribute("name") == bindingRef);
            if (binding is null)
            {
                warnings.Add($"port '{port.Attribute("name")}' names the binding '{bindingRef}', which is not in this document, and was skipped.");
                continue;
            }

            // SOAP 1.1 and 1.2 differ only in the namespace of the binding elements and in how the
            // action travels — a header for 1.1, a content-type parameter for 1.2.
            bool soap12 = binding.Elements(Soap12, "binding").Any();
            var soapNs = soap12 ? Soap12 : Soap11;
            string? address = port.Elements(soapNs, "address").FirstOrDefault()?.Attribute("location");
            if (address is null)
            {
                warnings.Add($"port '{port.Attribute("name")}' has no SOAP address and was skipped.");
                continue;
            }

            string? portTypeRef = Local(binding.Attribute("type"));
            if (portTypeRef is null || !portTypes.TryGetValue(portTypeRef, out var portType))
            {
                warnings.Add($"binding '{bindingRef}' names a portType that is not in this document and was skipped.");
                continue;
            }

            var portFolder = new CollectionNode
            {
                Name = port.Attribute("name") ?? bindingRef ?? "port",
                IsFolder = true
            };

            foreach (var operation in portType.Elements(Wsdl, "operation"))
            {
                string operationName = operation.Attribute("name") ?? "operation";
                var bindingOperation = binding.Elements(Wsdl, "operation")
                    .FirstOrDefault(o => o.Attribute("name") == operationName);
                string soapAction = bindingOperation?.Elements(soapNs, "operation").FirstOrDefault()
                    ?.Attribute("soapAction") ?? "";
                // An RPC operation's element is in the namespace its binding gives, not in the document's.
                string? rpcNamespace = bindingOperation?.Elements(Wsdl, "input").FirstOrDefault()
                    ?.Elements(soapNs, "body").FirstOrDefault()?.Attribute("namespace");

                var model = new RequestModel
                {
                    Method = "POST",
                    Path = address,
                    Body = BuildEnvelope(operation, messages, targetNamespace, rpcNamespace, soap12, operationName)
                };

                if (soap12)
                {
                    // SOAP 1.2 carries the action as a content-type parameter, not a header.
                    model.ContentType = soapAction.Length > 0
                        ? $"application/soap+xml;charset=UTF-8;action=\"{soapAction}\""
                        : "application/soap+xml;charset=UTF-8";
                }
                else
                {
                    model.ContentType = "text/xml;charset=UTF-8";
                    model.Headers.Add(new HeaderRow { Name = "SOAPAction", Value = $"\"{soapAction}\"" });
                }

                portFolder.Children.Add(new CollectionNode
                {
                    Name = operationName, IsFolder = false, Request = model
                });
            }

            if (portFolder.Children.Count > 0) root.Children.Add(portFolder);
        }

        if (root.Children.Count == 0)
            warnings.Add("no SOAP operations were found — the document may describe only HTTP bindings, or its service may be in an imported file.");

        return new WsdlImportResult(root, warnings);
    }

    /// <summary>A SOAP envelope skeleton for one operation: the right envelope namespace, the
    /// operation element in the service's target namespace, and one commented placeholder per
    /// message part. The comment names the part's element or type rather than inventing a value,
    /// because the schema is not expanded — saying "fill this in, it is a PurchaseOrder" is honest,
    /// where a fabricated instance would look authoritative and be wrong.</summary>
    private static string BuildEnvelope(
        Element operation, IReadOnlyDictionary<string, Element> messages,
        string targetNamespace, string? rpcNamespace, bool soap12, string operationName)
    {
        string envelopeNs = soap12
            ? "http://www.w3.org/2003/05/soap-envelope"
            : "http://schemas.xmlsoap.org/soap/envelope/";

        var parts = new List<string>();
        bool allElements = true;
        string? inputRef = Local(operation.Elements(Wsdl, "input").FirstOrDefault()?.Attribute("message"));
        if (inputRef is not null && messages.TryGetValue(inputRef, out var message))
        {
            foreach (var part in message.Elements(Wsdl, "part"))
            {
                string partName = part.Attribute("name") ?? "part";
                string? element = Local(part.Attribute("element"));
                string? type = Local(part.Attribute("type"));
                // Document/literal names an element; RPC/encoded names a type. Either way the
                // placeholder says which, so the person filling it in knows what to look up.
                if (element is null) allElements = false;
                // The element lives in its schema's namespace, which is often not the WSDL's own
                // (StockQuote's xsd1: beside tns:): it is resolved through the prefix the part used.
                string qualified = "tns:" + element;
                if (element is not null && part.Attribute("element") is { } raw)
                {
                    int colon = raw.IndexOf(':');
                    string? ns = part.NamespaceOf(colon > 0 ? raw[..colon] : "");
                    if (!string.IsNullOrEmpty(ns) && ns != targetNamespace)
                    {
                        string prefix = "ns" + parts.Count;
                        qualified = $"{prefix}:{element}";
                        parts.Add($"      <!-- {partName}: element {element} — fill in from the schema -->\n      <{qualified} xmlns:{prefix}=\"{SecurityElement.Escape(ns)}\"></{qualified}>");
                        continue;
                    }
                }
                parts.Add(element is not null
                    ? $"      <!-- {partName}: element {element} — fill in from the schema -->\n      <{qualified}></{qualified}>"
                    : $"      <!-- {partName}: type {type ?? "unknown"} — fill in from the schema -->\n      <{partName}></{partName}>");
            }
        }

        string body = parts.Count > 0
            ? string.Join("\n", parts)
            : "      <!-- this operation takes no parameters -->";

        // Document/literal: the part's element IS the body's content (in the wrapped style, an
        // element named after the operation) — wrapping it in the operation name again gives
        // <tns:GetQuote><GetQuote/></tns:GetQuote>, which the service refuses. RPC style names
        // types, and the operation element is the wrapper the parts go in.
        if (parts.Count > 0 && allElements)
            return $"""
            <?xml version="1.0" encoding="UTF-8"?>
            <soap:Envelope xmlns:soap="{envelopeNs}" xmlns:tns="{SecurityElement.Escape(targetNamespace)}">
              <soap:Header/>
              <soap:Body>
            {body.Replace("\n      ", "\n    ").Replace("      <!--", "    <!--")}
              </soap:Body>
            </soap:Envelope>
            """;

        bool ownNamespace = !string.IsNullOrEmpty(rpcNamespace) && rpcNamespace != targetNamespace;
        string wrapper = ownNamespace ? $"op:{operationName}" : $"tns:{operationName}";
        string declared = ownNamespace ? $" xmlns:op=\"{SecurityElement.Escape(rpcNamespace)}\"" : "";
        return $"""
            <?xml version="1.0" encoding="UTF-8"?>
            <soap:Envelope xmlns:soap="{envelopeNs}" xmlns:tns="{SecurityElement.Escape(targetNamespace)}">
              <soap:Header/>
              <soap:Body>
                <{wrapper}{declared}>
            {body}
                </{wrapper}>
              </soap:Body>
            </soap:Envelope>
            """;
    }

    /// <summary>The local part of a possibly-prefixed qualified name: <c>tns:Foo</c> is
    /// <c>Foo</c>. Prefix resolution is unnecessary here because every reference this parser
    /// follows is within one document.</summary>
    private static string? Local(string? qualifiedName)
    {
        if (qualifiedName is null) return null;
        int colon = qualifiedName.IndexOf(':');
        return colon < 0 ? qualifiedName : qualifiedName[(colon + 1)..];
    }

    /// <summary>One element of the document. LINQ to XML would do, but this is the only use for it,
    /// and it costs the released exe some hundred kilobytes.</summary>
    private sealed class Element(string ns, string name, Element? parent)
    {
        private readonly List<Element> _children = new();
        private readonly List<(string Name, string Value)> _attributes = new(), _prefixes = new();

        public Element? Parent => parent;
        public bool Is(string wantedNs, string wantedName) => name == wantedName && ns == wantedNs;
        public string? Attribute(string wanted) => _attributes.FirstOrDefault(a => a.Name == wanted).Value;
        public IEnumerable<Element> Elements(string ns, string name) => _children.Where(c => c.Is(ns, name));

        public IEnumerable<Element> Descendants(string ns, string name)
        {
            var open = new Stack<Element>();
            open.Push(this);
            while (open.TryPop(out var e))
            {
                if (e != this && e.Is(ns, name)) yield return e;
                for (int i = e._children.Count - 1; i >= 0; i--) open.Push(e._children[i]);
            }
        }

        /// <summary>The namespace a prefix ("" for the default one) stands for here; null when it is not declared.</summary>
        public string? NamespaceOf(string prefix)
        {
            for (Element? e = this; e is not null; e = e.Parent)
                foreach (var (declared, uri) in e._prefixes)
                    if (declared == prefix) return uri;
            return null;
        }

        public static Element From(XmlReader reader, Element? parent)
        {
            var element = new Element(reader.NamespaceURI, reader.LocalName, parent);
            parent?._children.Add(element);
            while (reader.MoveToNextAttribute())
            {
                if (reader.Prefix == "xmlns") element._prefixes.Add((reader.LocalName, reader.Value));
                else if (reader.Prefix.Length > 0) continue;   // nothing here reads one
                else if (reader.LocalName == "xmlns") element._prefixes.Add(("", reader.Value));
                else element._attributes.Add((reader.LocalName, reader.Value));
            }
            reader.MoveToElement();
            return element;
        }
    }

    private static Element? Read(string xml)
    {
        // A DTD is skipped, not read: a WSDL has no use for one.
        using var reader = XmlReader.Create(new StringReader(xml), new XmlReaderSettings { DtdProcessing = DtdProcessing.Ignore, XmlResolver = null });
        Element? root = null, open = null;
        while (reader.Read())
        {
            if (reader.NodeType == XmlNodeType.EndElement) { open = open?.Parent; continue; }
            if (reader.NodeType != XmlNodeType.Element) continue;
            bool empty = reader.IsEmptyElement;
            var element = Element.From(reader, open);
            root ??= element;
            if (!empty) open = element;
        }
        return root;
    }
}
