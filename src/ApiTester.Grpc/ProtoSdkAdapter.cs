using ApiTester.Core;
using Google.Protobuf.Reflection;

namespace ApiTester.Grpc;

/// <summary>Converts compiled <c>.proto</c> descriptors into package-free <see cref="SdkSchema"/>
/// IR models consumed by <see cref="SdkGenerator"/>.
/// <para>CLI callers (<c>certapi export sdk --from-proto</c>) use <see cref="FromProtoFiles"/>
/// (resolving local imports via <c>ProtoSourceCompiler.CompileFiles</c>); MCP callers strictly
/// use <see cref="FromProtoSource"/> (<c>ProtoSourceCompiler.CompileSource</c>, in-memory only,
/// zero disk reads).</para></summary>
public static class ProtoSdkAdapter
{
    public static SdkSchema FromProtoFiles(IReadOnlyList<string> protoPaths, IReadOnlyList<string>? includeDirs = null)
    {
        var files = ProtoSourceCompiler.CompileFiles(protoPaths, includeDirs ?? Array.Empty<string>());
        return BuildSchema(files, sourceKind: "proto");
    }

    public static SdkSchema FromProtoSource(string protoText, string fileName = "inline.proto")
    {
        if (string.IsNullOrWhiteSpace(protoText))
            throw new GrpcDescriptorSetException("Proto source text is empty.");
        var files = ProtoSourceCompiler.CompileSource(protoText, fileName);
        return BuildSchema(files, sourceKind: "proto");
    }

    private static SdkSchema BuildSchema(IReadOnlyList<FileDescriptorProto> files, string sourceKind)
    {
        var schema = new SdkSchema
        {
            Title = "GrpcApiClient",
            SourceKind = sourceKind
        };
        var typeMap = new Dictionary<string, SdkType>(StringComparer.OrdinalIgnoreCase);
        // Maps normalized proto FQN (without leading '.', e.g. "acme.v1.Order.Item") -> flattened SdkType.Name ("Order_Item")
        var fqnToTypeName = new Dictionary<string, string>(StringComparer.Ordinal);
        // Maps MapEntry proto FQN (e.g. "acme.v1.Order.LabelsEntry") -> its value FieldDescriptorProto
        var mapEntryValues = new Dictionary<string, FieldDescriptorProto>(StringComparer.Ordinal);
        var pendingMessages = new List<(DescriptorProto Msg, string FlatName, string ScopeFqn)>();

        // Pass 1: register all top-level and nested enums, messages, and map entries with exact FQN bindings.
        foreach (var file in files)
        {
            if (file.Name.StartsWith("google/protobuf/", StringComparison.OrdinalIgnoreCase))
                continue;

            if (!string.IsNullOrWhiteSpace(file.Package) && schema.Title == "GrpcApiClient")
                schema.Title = file.Package;

            string pkgFqn = string.IsNullOrWhiteSpace(file.Package) ? "" : file.Package.Trim('.') + ".";

            foreach (var e in file.EnumType)
                RegisterEnum(e, flatPrefix: "", fqnPrefix: pkgFqn, typeMap, fqnToTypeName);

            foreach (var msg in file.MessageType)
                RegisterMessage(msg, flatPrefix: "", fqnPrefix: pkgFqn, typeMap, fqnToTypeName, mapEntryValues, pendingMessages);
        }

        // Pass 2: populate message fields now that every nested message, enum, and map<K,V> FQN is known.
        foreach (var (msg, flatName, scopeFqn) in pendingMessages)
        {
            var st = typeMap[flatName];
            foreach (var f in msg.Field)
            {
                string wireName = string.IsNullOrWhiteSpace(f.JsonName) ? f.Name : f.JsonName;
                string normalizedFqn = NormalizeFqn(f.TypeName);
                if (f.Type == FieldDescriptorProto.Types.Type.Message &&
                    mapEntryValues.TryGetValue(normalizedFqn, out var valField))
                {
                    string valType = MapProtoFieldType(valField, fqnToTypeName, scopeFqn);
                    st.Fields.Add(new SdkField
                    {
                        Name = f.Name,
                        WireName = wireName,
                        TypeName = "map:" + valType,
                        IsArray = false,
                        IsNullable = false,
                        IsRequired = false
                    });
                    continue;
                }

                string typeName = MapProtoFieldType(f, fqnToTypeName, scopeFqn);
                st.Fields.Add(new SdkField
                {
                    Name = f.Name,
                    WireName = wireName,
                    TypeName = typeName,
                    IsArray = f.Label == FieldDescriptorProto.Types.Label.Repeated,
                    IsNullable = f.Proto3Optional || f.Label == FieldDescriptorProto.Types.Label.Optional,
                    IsRequired = f.Label == FieldDescriptorProto.Types.Label.Required
                });
            }
        }

        // Pass 3: collect gRPC service RPC operations with exact FQN type resolution.
        foreach (var file in files)
        {
            if (file.Name.StartsWith("google/protobuf/", StringComparison.OrdinalIgnoreCase))
                continue;
            string pkgPrefix = string.IsNullOrWhiteSpace(file.Package) ? "" : file.Package + ".";

            foreach (var svc in file.Service)
            {
                string fullSvc = pkgPrefix + svc.Name;
                if (schema.Title == "GrpcApiClient") schema.Title = svc.Name;
                foreach (var rpc in svc.Method)
                {
                    string inType = ResolveReference(rpc.InputType, fqnToTypeName, pkgPrefix);
                    string outType = ResolveReference(rpc.OutputType, fqnToTypeName, pkgPrefix);
                    schema.Operations.Add(new SdkOperation
                    {
                        Name = $"{svc.Name}_{rpc.Name}",
                        ServiceName = fullSvc,
                        HttpMethod = "POST",
                        PathTemplate = $"/{fullSvc}/{rpc.Name}",
                        RequestType = string.IsNullOrEmpty(inType) ? null : inType,
                        ResponseType = string.IsNullOrEmpty(outType) ? null : outType,
                        IsGrpc = true,
                        ClientStreaming = rpc.ClientStreaming,
                        ServerStreaming = rpc.ServerStreaming,
                        Summary = $"gRPC {fullSvc}/{rpc.Name}"
                    });
                }
            }
        }

        schema.Types.AddRange(typeMap.Values.OrderBy(t => t.Name, StringComparer.OrdinalIgnoreCase));
        return schema;
    }

    private static void RegisterEnum(
        EnumDescriptorProto e, string flatPrefix, string fqnPrefix,
        Dictionary<string, SdkType> typeMap, Dictionary<string, string> fqnToTypeName)
    {
        string fqn = fqnPrefix + e.Name;
        if (fqnToTypeName.ContainsKey(fqn)) return;
        string flatName = MakeUniqueFlatName(flatPrefix + e.Name, typeMap);
        fqnToTypeName[fqn] = flatName;
        var st = new SdkType { Name = flatName, IsEnum = true };
        foreach (var v in e.Value)
            st.EnumValues.Add(v.Name);
        typeMap[flatName] = st;
    }

    private static void RegisterMessage(
        DescriptorProto msg, string flatPrefix, string fqnPrefix,
        Dictionary<string, SdkType> typeMap, Dictionary<string, string> fqnToTypeName,
        Dictionary<string, FieldDescriptorProto> mapEntryValues,
        List<(DescriptorProto Msg, string FlatName, string ScopeFqn)> pendingMessages)
    {
        string fqn = fqnPrefix + msg.Name;
        if (msg.Options?.MapEntry == true)
        {
            var valField = msg.Field.FirstOrDefault(f => f.Number == 2 || f.Name == "value");
            if (valField is not null)
                mapEntryValues[fqn] = valField;
            return;
        }
        if (fqnToTypeName.ContainsKey(fqn)) return;

        string flatName = MakeUniqueFlatName(flatPrefix + msg.Name, typeMap);
        fqnToTypeName[fqn] = flatName;
        typeMap[flatName] = new SdkType { Name = flatName };
        pendingMessages.Add((msg, flatName, fqn + "."));

        foreach (var nestedEnum in msg.EnumType)
            RegisterEnum(nestedEnum, flatName + "_", fqn + ".", typeMap, fqnToTypeName);

        foreach (var nestedMsg in msg.NestedType)
            RegisterMessage(nestedMsg, flatName + "_", fqn + ".", typeMap, fqnToTypeName, mapEntryValues, pendingMessages);
    }

    private static string MakeUniqueFlatName(string candidate, Dictionary<string, SdkType> typeMap)
    {
        if (!typeMap.ContainsKey(candidate)) return candidate;
        int n = 2;
        while (typeMap.ContainsKey($"{candidate}_{n}")) n++;
        return $"{candidate}_{n}";
    }

    private static string MapProtoFieldType(FieldDescriptorProto f, Dictionary<string, string> fqnToTypeName, string scopeFqn) => f.Type switch
    {
        FieldDescriptorProto.Types.Type.String => "string",
        FieldDescriptorProto.Types.Type.Bytes => "bytes",
        FieldDescriptorProto.Types.Type.Bool => "bool",
        FieldDescriptorProto.Types.Type.Int32 or FieldDescriptorProto.Types.Type.Sint32 or
            FieldDescriptorProto.Types.Type.Sfixed32 or FieldDescriptorProto.Types.Type.Uint32 or
            FieldDescriptorProto.Types.Type.Fixed32 => "int32",
        FieldDescriptorProto.Types.Type.Int64 or FieldDescriptorProto.Types.Type.Sint64 or
            FieldDescriptorProto.Types.Type.Sfixed64 or FieldDescriptorProto.Types.Type.Uint64 or
            FieldDescriptorProto.Types.Type.Fixed64 => "int64",
        FieldDescriptorProto.Types.Type.Float or FieldDescriptorProto.Types.Type.Double => "number",
        FieldDescriptorProto.Types.Type.Message or FieldDescriptorProto.Types.Type.Enum => ResolveReference(f.TypeName, fqnToTypeName, scopeFqn),
        _ => "any"
    };

    private static string ResolveReference(string? rawTypeName, Dictionary<string, string> fqnToTypeName, string scopeFqn)
    {
        string norm = NormalizeFqn(rawTypeName);
        if (norm.Length == 0) return "any";
        if (fqnToTypeName.TryGetValue(norm, out string? exact))
            return exact;
        // Relative lookup up the enclosing scope chain (e.g. "Item" inside "acme.v1.Order.")
        string scope = scopeFqn.TrimEnd('.');
        while (true)
        {
            string candidate = scope.Length > 0 ? scope + "." + norm : norm;
            if (fqnToTypeName.TryGetValue(candidate, out string? scoped))
                return scoped;
            int dot = scope.LastIndexOf('.');
            if (dot < 0) break;
            scope = scope[..dot];
        }
        return ShortTypeName(rawTypeName);
    }

    private static string NormalizeFqn(string? raw) =>
        string.IsNullOrWhiteSpace(raw) ? "" : raw.Trim().TrimStart('.');

    private static string ShortTypeName(string? raw)
    {
        string trimmed = NormalizeFqn(raw);
        if (trimmed.Length == 0) return "any";
        int dot = trimmed.LastIndexOf('.');
        return dot >= 0 ? trimmed[(dot + 1)..] : trimmed;
    }
}
