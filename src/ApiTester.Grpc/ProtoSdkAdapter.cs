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

        foreach (var file in files)
        {
            // Skip Google Well-Known Type stubs from polluting the primary generated client types unless referenced
            if (file.Name.StartsWith("google/protobuf/", StringComparison.OrdinalIgnoreCase))
                continue;

            if (!string.IsNullOrWhiteSpace(file.Package) && schema.Title == "GrpcApiClient")
                schema.Title = file.Package;

            string pkgPrefix = string.IsNullOrWhiteSpace(file.Package) ? "" : file.Package + ".";

            foreach (var e in file.EnumType)
                AddEnum(e, pkgPrefix, typeMap);

            foreach (var msg in file.MessageType)
                AddMessage(msg, pkgPrefix, typeMap);

            foreach (var svc in file.Service)
            {
                string fullSvc = pkgPrefix + svc.Name;
                if (schema.Title == "GrpcApiClient") schema.Title = svc.Name;
                foreach (var rpc in svc.Method)
                {
                    string inType = ShortTypeName(rpc.InputType);
                    string outType = ShortTypeName(rpc.OutputType);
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

    private static void AddEnum(EnumDescriptorProto e, string prefix, Dictionary<string, SdkType> typeMap)
    {
        string name = ShortTypeName(prefix + e.Name);
        if (typeMap.ContainsKey(name)) return;
        var st = new SdkType { Name = name, IsEnum = true };
        foreach (var v in e.Value)
            st.EnumValues.Add(v.Name);
        typeMap[name] = st;
    }

    private static void AddMessage(DescriptorProto msg, string prefix, Dictionary<string, SdkType> typeMap)
    {
        if (msg.Options?.MapEntry == true) return;
        string fullName = prefix + msg.Name;
        string name = ShortTypeName(fullName);
        if (typeMap.ContainsKey(name)) return;

        var st = new SdkType { Name = name };
        typeMap[name] = st;

        foreach (var nestedEnum in msg.EnumType)
            AddEnum(nestedEnum, fullName + "_", typeMap);

        foreach (var nestedMsg in msg.NestedType)
            AddMessage(nestedMsg, fullName + "_", typeMap);

        foreach (var f in msg.Field)
        {
            string wireName = string.IsNullOrWhiteSpace(f.JsonName) ? f.Name : f.JsonName;
            string typeName = MapProtoFieldType(f);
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

    private static string MapProtoFieldType(FieldDescriptorProto f) => f.Type switch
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
        FieldDescriptorProto.Types.Type.Message or FieldDescriptorProto.Types.Type.Enum => ShortTypeName(f.TypeName),
        _ => "any"
    };

    private static string ShortTypeName(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return "any";
        string trimmed = raw.Trim().TrimStart('.');
        int dot = trimmed.LastIndexOf('.');
        return dot >= 0 ? trimmed[(dot + 1)..] : trimmed;
    }
}
