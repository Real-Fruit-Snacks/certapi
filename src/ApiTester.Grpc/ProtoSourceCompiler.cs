using System.Text;
using Google.Protobuf;
using Google.Protobuf.Reflection;
using Google.Protobuf.WellKnownTypes;

namespace ApiTester.Grpc;

/// <summary>Zero-dependency <c>.proto</c> (proto2 + proto3) lexer, parser, and multi-file resolver
/// that compiles <c>.proto</c> source files directly into <see cref="FileDescriptorProto"/>s
/// consumable by <see cref="DescriptorPool.FromDescriptorSet"/> — eliminating the external
/// <c>protoc</c> dependency for <c>certapi grpc --proto</c>.
///
/// <para>Supports: <c>syntax</c> (proto2/proto3), <c>package</c>, <c>import [public|weak]</c>,
/// <c>option</c>, nested <c>message</c> &amp; <c>enum</c> (with <c>allow_alias</c>),
/// <c>optional</c>/<c>repeated</c>/<c>required</c>, proto3 <c>optional</c> synthetic oneofs,
/// <c>oneof</c>, <c>map&lt;K,V&gt;</c>, <c>reserved</c>, <c>service</c>/<c>rpc</c> streaming
/// modifiers, and auto-resolved Google Well-Known Types. Unsupported constructs (<c>extend</c>,
/// <c>extensions</c>, <c>edition</c>) fail cleanly with line/column diagnostics.</para></summary>
internal static class ProtoSourceCompiler
{
    private static readonly Dictionary<string, Func<ByteString>> WellKnownTypes = new(StringComparer.Ordinal)
    {
        ["google/protobuf/any.proto"] = () => AnyReflection.Descriptor.SerializedData,
        ["google/protobuf/api.proto"] = () => ApiReflection.Descriptor.SerializedData,
        ["google/protobuf/descriptor.proto"] = () => DescriptorReflection.Descriptor.SerializedData,
        ["google/protobuf/duration.proto"] = () => DurationReflection.Descriptor.SerializedData,
        ["google/protobuf/empty.proto"] = () => EmptyReflection.Descriptor.SerializedData,
        ["google/protobuf/field_mask.proto"] = () => FieldMaskReflection.Descriptor.SerializedData,
        ["google/protobuf/source_context.proto"] = () => SourceContextReflection.Descriptor.SerializedData,
        ["google/protobuf/struct.proto"] = () => StructReflection.Descriptor.SerializedData,
        ["google/protobuf/timestamp.proto"] = () => TimestampReflection.Descriptor.SerializedData,
        ["google/protobuf/type.proto"] = () => TypeReflection.Descriptor.SerializedData,
        ["google/protobuf/wrappers.proto"] = () => WrappersReflection.Descriptor.SerializedData,
    };

    private static readonly Dictionary<string, FieldDescriptorProto.Types.Type> ScalarTypes = new(StringComparer.Ordinal)
    {
        ["double"] = FieldDescriptorProto.Types.Type.Double,
        ["float"] = FieldDescriptorProto.Types.Type.Float,
        ["int64"] = FieldDescriptorProto.Types.Type.Int64,
        ["uint64"] = FieldDescriptorProto.Types.Type.Uint64,
        ["int32"] = FieldDescriptorProto.Types.Type.Int32,
        ["fixed64"] = FieldDescriptorProto.Types.Type.Fixed64,
        ["fixed32"] = FieldDescriptorProto.Types.Type.Fixed32,
        ["bool"] = FieldDescriptorProto.Types.Type.Bool,
        ["string"] = FieldDescriptorProto.Types.Type.String,
        ["bytes"] = FieldDescriptorProto.Types.Type.Bytes,
        ["uint32"] = FieldDescriptorProto.Types.Type.Uint32,
        ["sfixed32"] = FieldDescriptorProto.Types.Type.Sfixed32,
        ["sfixed64"] = FieldDescriptorProto.Types.Type.Sfixed64,
        ["sint32"] = FieldDescriptorProto.Types.Type.Sint32,
        ["sint64"] = FieldDescriptorProto.Types.Type.Sint64,
    };

    public static IReadOnlyList<FileDescriptorProto> CompileFiles(
        IReadOnlyList<string> inputs,
        IReadOnlyList<string> includeDirs)
    {
        if (inputs.Count == 0)
            throw new GrpcDescriptorSetException("At least one --proto file or directory is required.");

        var searchRoots = new List<string>();
        foreach (var dir in includeDirs)
        {
            if (!Directory.Exists(dir))
                throw new GrpcDescriptorSetException($"Proto import path not found: {dir}");
            searchRoots.Add(Path.GetFullPath(dir));
        }

        var rootFiles = new List<(string LogicalName, string FullPath)>();
        foreach (var raw in inputs)
        {
            if (Directory.Exists(raw))
            {
                string fullDir = Path.GetFullPath(raw);
                if (!searchRoots.Contains(fullDir, StringComparer.OrdinalIgnoreCase))
                    searchRoots.Add(fullDir);
                var found = Directory.GetFiles(fullDir, "*.proto", SearchOption.AllDirectories)
                    .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
                    .ToList();
                if (found.Count == 0)
                    throw new GrpcDescriptorSetException($"No .proto files found in directory '{raw}'.");
                foreach (var f in found)
                    rootFiles.Add((NormalizeProtoName(Path.GetRelativePath(fullDir, f)), f));
            }
            else if (File.Exists(raw))
            {
                string full = Path.GetFullPath(raw);
                string? parent = Path.GetDirectoryName(full);
                if (parent is not null && !searchRoots.Contains(parent, StringComparer.OrdinalIgnoreCase))
                    searchRoots.Add(parent);
                string logical = LogicalNameFor(full, searchRoots);
                rootFiles.Add((logical, full));
            }
            else
            {
                throw new GrpcDescriptorSetException($"Proto file or directory not found: {raw}");
            }
        }

        var compiled = new Dictionary<string, FileDescriptorProto>(StringComparer.Ordinal);
        var queue = new Queue<(string LogicalName, string? FullPath)>();
        foreach (var rf in rootFiles) queue.Enqueue(rf);

        while (queue.Count > 0)
        {
            var (logicalName, fullPath) = queue.Dequeue();
            if (compiled.ContainsKey(logicalName)) continue;

            if (fullPath is null && WellKnownTypes.TryGetValue(logicalName, out var wktFactory))
            {
                var wkt = FileDescriptorProto.Parser.ParseFrom(wktFactory());
                compiled[logicalName] = wkt;
                foreach (var dep in wkt.Dependency)
                    if (!compiled.ContainsKey(dep)) queue.Enqueue((dep, ResolveImport(dep, searchRoots)));
                continue;
            }

            if (fullPath is null || !File.Exists(fullPath))
                throw new GrpcDescriptorSetException(
                    $"Could not resolve imported .proto file '{logicalName}'. Pass --proto-path <dir> pointing to its import root.");

            string text;
            try { text = File.ReadAllText(fullPath, Encoding.UTF8); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                throw new GrpcDescriptorSetException($"Could not read '{fullPath}': {ex.Message}");
            }

            var parser = new Parser(text, logicalName);
            var fileProto = parser.ParseFile();
            compiled[logicalName] = fileProto;

            foreach (var dep in fileProto.Dependency)
            {
                if (compiled.ContainsKey(dep)) continue;
                string? resolved = ResolveImport(dep, searchRoots);
                if (resolved is null && !WellKnownTypes.ContainsKey(dep))
                    throw new GrpcDescriptorSetException(
                        $"'{logicalName}' imports '{dep}', which was not found in any --proto-path directory.");
                queue.Enqueue((dep, resolved));
            }
        }

        // Resolve unqualified & relative message/enum type references across the full compiled graph.
        ResolveTypeNames(compiled.Values.ToList());
        return compiled.Values.ToList();
    }

    /// <summary>Parses a single in-memory <c>.proto</c> document (useful for unit tests).</summary>
    public static IReadOnlyList<FileDescriptorProto> CompileSource(string protoText, string fileName = "inline.proto")
    {
        var compiled = new Dictionary<string, FileDescriptorProto>(StringComparer.Ordinal);
        var parsed = new Parser(protoText, fileName).ParseFile();
        compiled[fileName] = parsed;

        var queue = new Queue<string>(parsed.Dependency);
        while (queue.Count > 0)
        {
            string dep = queue.Dequeue();
            if (compiled.ContainsKey(dep)) continue;
            if (!WellKnownTypes.TryGetValue(dep, out var factory))
                throw new GrpcDescriptorSetException($"Inline proto '{fileName}' imports unresolved file '{dep}'.");
            var wkt = FileDescriptorProto.Parser.ParseFrom(factory());
            compiled[dep] = wkt;
            foreach (var d in wkt.Dependency)
                if (!compiled.ContainsKey(d)) queue.Enqueue(d);
        }

        ResolveTypeNames(compiled.Values.ToList());
        return compiled.Values.ToList();
    }

    private static string LogicalNameFor(string fullPath, IReadOnlyList<string> searchRoots)
    {
        foreach (var root in searchRoots)
        {
            string rel = Path.GetRelativePath(root, fullPath);
            if (!rel.StartsWith("..", StringComparison.Ordinal) && !Path.IsPathRooted(rel))
                return NormalizeProtoName(rel);
        }
        return NormalizeProtoName(Path.GetFileName(fullPath));
    }

    private static string? ResolveImport(string importName, IReadOnlyList<string> searchRoots)
    {
        string osRel = importName.Replace('/', Path.DirectorySeparatorChar);
        foreach (var root in searchRoots)
        {
            string candidate = Path.Combine(root, osRel);
            if (File.Exists(candidate)) return candidate;
        }
        return null;
    }

    private static string NormalizeProtoName(string path) => path.Replace('\\', '/').TrimStart('/');

    // ---- Type resolution across messages, enums, and RPC methods ----

    private static void ResolveTypeNames(IReadOnlyList<FileDescriptorProto> files)
    {
        var kindMap = new Dictionary<string, FieldDescriptorProto.Types.Type>(StringComparer.Ordinal);
        foreach (var f in files)
        {
            string pkgPrefix = string.IsNullOrEmpty(f.Package) ? "" : "." + f.Package;
            foreach (var e in f.EnumType)
                kindMap[$"{pkgPrefix}.{e.Name}"] = FieldDescriptorProto.Types.Type.Enum;
            foreach (var m in f.MessageType)
                IndexMessageSymbols(m, pkgPrefix, kindMap);
        }

        foreach (var f in files)
        {
            string pkgScope = string.IsNullOrEmpty(f.Package) ? "" : "." + f.Package;
            foreach (var m in f.MessageType)
                ResolveMessageTypes(m, pkgScope, kindMap, f.Name);
            foreach (var svc in f.Service)
            {
                foreach (var rpc in svc.Method)
                {
                    rpc.InputType = ResolveSymbol(rpc.InputType, pkgScope, kindMap, f.Name, out var inKind);
                    if (inKind != FieldDescriptorProto.Types.Type.Message)
                        throw new GrpcDescriptorSetException($"RPC '{svc.Name}.{rpc.Name}' input type '{rpc.InputType}' is not a message.");
                    rpc.OutputType = ResolveSymbol(rpc.OutputType, pkgScope, kindMap, f.Name, out var outKind);
                    if (outKind != FieldDescriptorProto.Types.Type.Message)
                        throw new GrpcDescriptorSetException($"RPC '{svc.Name}.{rpc.Name}' output type '{rpc.OutputType}' is not a message.");
                }
            }
        }
    }

    private static void IndexMessageSymbols(
        DescriptorProto msg, string parentScope, Dictionary<string, FieldDescriptorProto.Types.Type> kindMap)
    {
        string full = $"{parentScope}.{msg.Name}";
        kindMap[full] = FieldDescriptorProto.Types.Type.Message;
        foreach (var e in msg.EnumType)
            kindMap[$"{full}.{e.Name}"] = FieldDescriptorProto.Types.Type.Enum;
        foreach (var nested in msg.NestedType)
            IndexMessageSymbols(nested, full, kindMap);
    }

    private static void ResolveMessageTypes(
        DescriptorProto msg, string parentScope, Dictionary<string, FieldDescriptorProto.Types.Type> kindMap, string fileName)
    {
        string myScope = $"{parentScope}.{msg.Name}";
        foreach (var field in msg.Field)
        {
            if (string.IsNullOrEmpty(field.TypeName)) continue;
            field.TypeName = ResolveSymbol(field.TypeName, myScope, kindMap, fileName, out var resolvedKind);
            field.Type = resolvedKind;
        }
        foreach (var nested in msg.NestedType)
            ResolveMessageTypes(nested, myScope, kindMap, fileName);
    }

    private static string ResolveSymbol(
        string raw,
        string currentScope,
        Dictionary<string, FieldDescriptorProto.Types.Type> kindMap,
        string fileName,
        out FieldDescriptorProto.Types.Type kind)
    {
        if (raw.StartsWith('.'))
        {
            if (kindMap.TryGetValue(raw, out kind)) return raw;
            throw new GrpcDescriptorSetException($"Unresolved type '{raw}' referenced in '{fileName}'.");
        }

        // Protobuf lexical scope lookup: walk from innermost scope outward to root.
        string scope = currentScope;
        while (true)
        {
            string candidate = string.IsNullOrEmpty(scope) ? "." + raw : $"{scope}.{raw}";
            if (kindMap.TryGetValue(candidate, out kind)) return candidate;
            int dot = scope.LastIndexOf('.');
            if (dot <= 0) break;
            scope = scope[..dot];
        }
        string top = "." + raw;
        if (kindMap.TryGetValue(top, out kind)) return top;
        throw new GrpcDescriptorSetException($"Unresolved type '{raw}' referenced in '{fileName}'.");
    }

    // ---- Lexer & Recursive-Descent Parser ----

    private enum TokKind { Eof, Ident, String, Number, Symbol }
    private readonly record struct Token(TokKind Kind, string Text, int Line, int Col);

    private sealed class Parser
    {
        private readonly string _fileName;
        private readonly List<Token> _tokens;
        private int _pos;

        public Parser(string source, string fileName)
        {
            _fileName = fileName;
            _tokens = Tokenize(source, fileName);
        }

        private Token Peek(int offset = 0) => _pos + offset < _tokens.Count ? _tokens[_pos + offset] : _tokens[^1];
        private Token Next() => _pos < _tokens.Count ? _tokens[_pos++] : _tokens[^1];

        private GrpcDescriptorSetException Error(Token tok, string message) =>
            new($"{_fileName}:{tok.Line}:{tok.Col}: {message}");

        private Token ExpectSymbol(string sym)
        {
            var t = Next();
            if (t.Kind != TokKind.Symbol || t.Text != sym)
                throw Error(t, $"Expected '{sym}', found '{t.Text}'.");
            return t;
        }

        private Token ExpectIdent()
        {
            var t = Next();
            if (t.Kind != TokKind.Ident)
                throw Error(t, $"Expected identifier, found '{t.Text}'.");
            return t;
        }

        private string ReadStringLiteral()
        {
            var t = Next();
            if (t.Kind != TokKind.String) throw Error(t, $"Expected string literal, found '{t.Text}'.");
            var sb = new StringBuilder(t.Text);
            while (Peek().Kind == TokKind.String) sb.Append(Next().Text);
            return sb.ToString();
        }

        private string ReadQualifiedIdent()
        {
            var sb = new StringBuilder();
            if (Peek().Kind == TokKind.Symbol && Peek().Text == ".")
                sb.Append(Next().Text);
            sb.Append(ExpectIdent().Text);
            while (Peek().Kind == TokKind.Symbol && Peek().Text == ".")
            {
                sb.Append(Next().Text);
                sb.Append(ExpectIdent().Text);
            }
            return sb.ToString();
        }

        private int ReadInt32()
        {
            bool neg = false;
            if (Peek().Kind == TokKind.Symbol && Peek().Text == "-") { Next(); neg = true; }
            var t = Next();
            if (t.Kind != TokKind.Number) throw Error(t, $"Expected integer, found '{t.Text}'.");
            long val;
            if (t.Text.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                val = Convert.ToInt64(t.Text[2..], 16);
            else if (t.Text.Length > 1 && t.Text[0] == '0' && t.Text.All(c => c is >= '0' and <= '7'))
                val = Convert.ToInt64(t.Text, 8);
            else if (!long.TryParse(t.Text, out val))
                throw Error(t, $"Invalid integer '{t.Text}'.");
            if (neg) val = -val;
            return checked((int)val);
        }

        public FileDescriptorProto ParseFile()
        {
            var file = new FileDescriptorProto { Name = _fileName, Syntax = "proto2" };
            bool sawSyntax = false;

            while (Peek().Kind != TokKind.Eof)
            {
                var t = Peek();
                if (t.Kind == TokKind.Symbol && t.Text == ";") { Next(); continue; }

                if (t.Kind == TokKind.Ident)
                {
                    switch (t.Text)
                    {
                        case "syntax":
                            Next();
                            ExpectSymbol("=");
                            string syn = ReadStringLiteral();
                            ExpectSymbol(";");
                            if (syn is not ("proto2" or "proto3"))
                                throw Error(t, $"Unsupported syntax '{syn}'; only proto2 and proto3 are supported.");
                            file.Syntax = syn;
                            sawSyntax = true;
                            continue;
                        case "edition":
                            throw Error(t, "Protobuf 'edition' syntax is not supported by the built-in .proto compiler; use proto2/proto3 or supply --protoset.");
                        case "package":
                            Next();
                            file.Package = ReadQualifiedIdent();
                            ExpectSymbol(";");
                            continue;
                        case "import":
                            Next();
                            bool isPublic = false, isWeak = false;
                            if (Peek().Kind == TokKind.Ident && Peek().Text == "public") { Next(); isPublic = true; }
                            else if (Peek().Kind == TokKind.Ident && Peek().Text == "weak") { Next(); isWeak = true; }
                            string dep = ReadStringLiteral();
                            ExpectSymbol(";");
                            int depIndex = file.Dependency.Count;
                            file.Dependency.Add(dep);
                            if (isPublic) file.PublicDependency.Add(depIndex);
                            if (isWeak) file.WeakDependency.Add(depIndex);
                            continue;
                        case "option":
                            SkipOptionStatement();
                            continue;
                        case "message":
                            file.MessageType.Add(ParseMessage(file.Syntax == "proto3"));
                            continue;
                        case "enum":
                            file.EnumType.Add(ParseEnum());
                            continue;
                        case "service":
                            file.Service.Add(ParseService());
                            continue;
                        case "extend":
                            throw Error(t, "Protobuf 'extend' blocks are not supported by the built-in .proto compiler; compile with protoc and pass --protoset.");
                    }
                }
                throw Error(t, $"Unexpected top-level token '{t.Text}'.");
            }

            if (!sawSyntax) file.Syntax = "proto2";
            return file;
        }

        private DescriptorProto ParseMessage(bool isProto3)
        {
            Next(); // 'message'
            string name = ExpectIdent().Text;
            ExpectSymbol("{");
            var msg = new DescriptorProto { Name = name };
            var proto3OptionalFields = new List<FieldDescriptorProto>();

            while (!(Peek().Kind == TokKind.Symbol && Peek().Text == "}"))
            {
                var t = Peek();
                if (t.Kind == TokKind.Eof) throw Error(t, $"Unterminated message '{name}'.");
                if (t.Kind == TokKind.Symbol && t.Text == ";") { Next(); continue; }

                if (t.Kind == TokKind.Ident)
                {
                    if (t.Text == "message") { msg.NestedType.Add(ParseMessage(isProto3)); continue; }
                    if (t.Text == "enum") { msg.EnumType.Add(ParseEnum()); continue; }
                    if (t.Text == "option") { SkipOptionStatement(); continue; }
                    if (t.Text == "reserved") { SkipStatement(); continue; }
                    if (t.Text is "extensions" or "extend")
                        throw Error(t, $"Protobuf '{t.Text}' is not supported by the built-in .proto compiler; use --protoset.");
                    if (t.Text == "oneof")
                    {
                        ParseOneof(msg, isProto3);
                        continue;
                    }
                    if (t.Text == "map" && Peek(1).Kind == TokKind.Symbol && Peek(1).Text == "<")
                    {
                        ParseMapField(msg);
                        continue;
                    }
                }

                var field = ParseField(isProto3, inOneof: false, out bool isProto3Opt);
                msg.Field.Add(field);
                if (isProto3Opt) proto3OptionalFields.Add(field);
            }
            ExpectSymbol("}");

            // Proto3 `optional` fields require synthetic trailing oneofs named `_<fieldName>`.
            foreach (var f in proto3OptionalFields)
            {
                int idx = msg.OneofDecl.Count;
                msg.OneofDecl.Add(new OneofDescriptorProto { Name = "_" + f.Name });
                f.OneofIndex = idx;
                f.Proto3Optional = true;
            }
            return msg;
        }

        private void ParseOneof(DescriptorProto msg, bool isProto3)
        {
            Next(); // 'oneof'
            string oneofName = ExpectIdent().Text;
            int oneofIndex = msg.OneofDecl.Count;
            msg.OneofDecl.Add(new OneofDescriptorProto { Name = oneofName });
            ExpectSymbol("{");
            while (!(Peek().Kind == TokKind.Symbol && Peek().Text == "}"))
            {
                var t = Peek();
                if (t.Kind == TokKind.Eof) throw Error(t, $"Unterminated oneof '{oneofName}'.");
                if (t.Kind == TokKind.Symbol && t.Text == ";") { Next(); continue; }
                if (t.Kind == TokKind.Ident && t.Text == "option") { SkipOptionStatement(); continue; }
                var field = ParseField(isProto3, inOneof: true, out _);
                field.OneofIndex = oneofIndex;
                msg.Field.Add(field);
            }
            ExpectSymbol("}");
        }

        private void ParseMapField(DescriptorProto msg)
        {
            Next(); // 'map'
            ExpectSymbol("<");
            string keyTypeName = ReadQualifiedIdent();
            ExpectSymbol(",");
            string valTypeName = ReadQualifiedIdent();
            ExpectSymbol(">");
            string fieldName = ExpectIdent().Text;
            ExpectSymbol("=");
            int number = ReadInt32();
            SkipFieldOptions();
            ExpectSymbol(";");

            if (!ScalarTypes.TryGetValue(keyTypeName, out var keyType))
                throw Error(Peek(), $"Map key type '{keyTypeName}' must be a scalar integral/string/bool type.");

            string entryName = ToPascalCase(fieldName) + "Entry";
            var keyField = new FieldDescriptorProto
            {
                Name = "key",
                JsonName = "key",
                Number = 1,
                Label = FieldDescriptorProto.Types.Label.Optional,
                Type = keyType
            };
            var valField = new FieldDescriptorProto
            {
                Name = "value",
                JsonName = "value",
                Number = 2,
                Label = FieldDescriptorProto.Types.Label.Optional
            };
            AssignFieldType(valField, valTypeName);

            var entry = new DescriptorProto
            {
                Name = entryName,
                Options = new MessageOptions { MapEntry = true }
            };
            entry.Field.Add(keyField);
            entry.Field.Add(valField);
            msg.NestedType.Add(entry);

            msg.Field.Add(new FieldDescriptorProto
            {
                Name = fieldName,
                JsonName = ToCamelCase(fieldName),
                Number = number,
                Label = FieldDescriptorProto.Types.Label.Repeated,
                Type = FieldDescriptorProto.Types.Type.Message,
                TypeName = entryName
            });
        }

        private FieldDescriptorProto ParseField(bool isProto3, bool inOneof, out bool isProto3Optional)
        {
            isProto3Optional = false;
            var label = FieldDescriptorProto.Types.Label.Optional;
            if (!inOneof && Peek().Kind == TokKind.Ident)
            {
                if (Peek().Text == "repeated") { Next(); label = FieldDescriptorProto.Types.Label.Repeated; }
                else if (Peek().Text == "required") { Next(); label = FieldDescriptorProto.Types.Label.Required; }
                else if (Peek().Text == "optional") { Next(); label = FieldDescriptorProto.Types.Label.Optional; isProto3Optional = isProto3; }
            }

            string typeName = ReadQualifiedIdent();
            string fieldName = ExpectIdent().Text;
            ExpectSymbol("=");
            int number = ReadInt32();
            string? jsonNameOverride = ParseFieldOptions(out string? defaultVal);
            ExpectSymbol(";");

            var field = new FieldDescriptorProto
            {
                Name = fieldName,
                JsonName = jsonNameOverride ?? ToCamelCase(fieldName),
                Number = number,
                Label = label
            };
            if (defaultVal is not null && !isProto3) field.DefaultValue = defaultVal;
            AssignFieldType(field, typeName);
            return field;
        }

        private static void AssignFieldType(FieldDescriptorProto field, string typeName)
        {
            if (ScalarTypes.TryGetValue(typeName, out var scalar))
                field.Type = scalar;
            else
            {
                field.Type = FieldDescriptorProto.Types.Type.Message; // refined in ResolveTypeNames
                field.TypeName = typeName;
            }
        }

        private EnumDescriptorProto ParseEnum()
        {
            Next(); // 'enum'
            string name = ExpectIdent().Text;
            ExpectSymbol("{");
            var en = new EnumDescriptorProto { Name = name };
            while (!(Peek().Kind == TokKind.Symbol && Peek().Text == "}"))
            {
                var t = Peek();
                if (t.Kind == TokKind.Eof) throw Error(t, $"Unterminated enum '{name}'.");
                if (t.Kind == TokKind.Symbol && t.Text == ";") { Next(); continue; }
                if (t.Kind == TokKind.Ident && t.Text == "reserved") { SkipStatement(); continue; }
                if (t.Kind == TokKind.Ident && t.Text == "option")
                {
                    Next();
                    string optName = ReadOptionName();
                    ExpectSymbol("=");
                    string optVal = ReadOptionValueAsString();
                    ExpectSymbol(";");
                    if (optName == "allow_alias" && optVal.Equals("true", StringComparison.OrdinalIgnoreCase))
                    {
                        en.Options ??= new EnumOptions();
                        en.Options.AllowAlias = true;
                    }
                    continue;
                }
                string valName = ExpectIdent().Text;
                ExpectSymbol("=");
                int num = ReadInt32();
                SkipFieldOptions();
                ExpectSymbol(";");
                en.Value.Add(new EnumValueDescriptorProto { Name = valName, Number = num });
            }
            ExpectSymbol("}");
            return en;
        }

        private ServiceDescriptorProto ParseService()
        {
            Next(); // 'service'
            string name = ExpectIdent().Text;
            ExpectSymbol("{");
            var svc = new ServiceDescriptorProto { Name = name };
            while (!(Peek().Kind == TokKind.Symbol && Peek().Text == "}"))
            {
                var t = Peek();
                if (t.Kind == TokKind.Eof) throw Error(t, $"Unterminated service '{name}'.");
                if (t.Kind == TokKind.Symbol && t.Text == ";") { Next(); continue; }
                if (t.Kind == TokKind.Ident && t.Text == "option") { SkipOptionStatement(); continue; }
                if (t.Kind == TokKind.Ident && t.Text == "rpc")
                {
                    Next();
                    string rpcName = ExpectIdent().Text;
                    ExpectSymbol("(");
                    bool clientStreaming = false;
                    if (Peek().Kind == TokKind.Ident && Peek().Text == "stream") { Next(); clientStreaming = true; }
                    string inType = ReadQualifiedIdent();
                    ExpectSymbol(")");
                    var ret = ExpectIdent();
                    if (ret.Text != "returns") throw Error(ret, $"Expected 'returns', found '{ret.Text}'.");
                    ExpectSymbol("(");
                    bool serverStreaming = false;
                    if (Peek().Kind == TokKind.Ident && Peek().Text == "stream") { Next(); serverStreaming = true; }
                    string outType = ReadQualifiedIdent();
                    ExpectSymbol(")");
                    if (Peek().Kind == TokKind.Symbol && Peek().Text == "{") SkipBraceBlock();
                    else ExpectSymbol(";");

                    svc.Method.Add(new MethodDescriptorProto
                    {
                        Name = rpcName,
                        InputType = inType,
                        OutputType = outType,
                        ClientStreaming = clientStreaming,
                        ServerStreaming = serverStreaming
                    });
                    continue;
                }
                throw Error(t, $"Unexpected token '{t.Text}' inside service '{name}'.");
            }
            ExpectSymbol("}");
            return svc;
        }

        private string? ParseFieldOptions(out string? defaultValue)
        {
            defaultValue = null;
            string? jsonName = null;
            if (!(Peek().Kind == TokKind.Symbol && Peek().Text == "[")) return null;
            Next(); // '['
            while (!(Peek().Kind == TokKind.Symbol && Peek().Text == "]"))
            {
                if (Peek().Kind == TokKind.Eof) throw Error(Peek(), "Unterminated field options '[...]'.");
                string optName = ReadOptionName();
                ExpectSymbol("=");
                string val = ReadOptionValueAsString();
                if (optName == "json_name") jsonName = val;
                else if (optName == "default") defaultValue = val;
                if (Peek().Kind == TokKind.Symbol && Peek().Text == ",") Next();
            }
            ExpectSymbol("]");
            return jsonName;
        }

        private void SkipFieldOptions() => ParseFieldOptions(out _);

        private void SkipOptionStatement()
        {
            Next(); // 'option'
            _ = ReadOptionName();
            ExpectSymbol("=");
            _ = ReadOptionValueAsString();
            ExpectSymbol(";");
        }

        private string ReadOptionName()
        {
            var sb = new StringBuilder();
            while (Peek().Kind != TokKind.Eof && !(Peek().Kind == TokKind.Symbol && Peek().Text is "=" or ";" or "," or "]"))
            {
                if (Peek().Kind == TokKind.Symbol && Peek().Text == "(")
                {
                    sb.Append(Next().Text);
                    while (Peek().Kind != TokKind.Eof && !(Peek().Kind == TokKind.Symbol && Peek().Text == ")"))
                        sb.Append(Next().Text);
                    if (Peek().Kind == TokKind.Symbol && Peek().Text == ")") sb.Append(Next().Text);
                }
                else sb.Append(Next().Text);
            }
            return sb.ToString();
        }

        private string ReadOptionValueAsString()
        {
            if (Peek().Kind == TokKind.Symbol && Peek().Text == "{")
            {
                SkipBraceBlock();
                return "{}";
            }
            if (Peek().Kind == TokKind.String) return ReadStringLiteral();
            var sb = new StringBuilder();
            if (Peek().Kind == TokKind.Symbol && Peek().Text is "-" or "+") sb.Append(Next().Text);
            sb.Append(Next().Text);
            return sb.ToString();
        }

        private void SkipBraceBlock()
        {
            ExpectSymbol("{");
            int depth = 1;
            while (depth > 0 && Peek().Kind != TokKind.Eof)
            {
                var t = Next();
                if (t.Kind == TokKind.Symbol && t.Text == "{") depth++;
                else if (t.Kind == TokKind.Symbol && t.Text == "}") depth--;
            }
        }

        private void SkipStatement()
        {
            while (Peek().Kind != TokKind.Eof)
            {
                var t = Next();
                if (t.Kind == TokKind.Symbol && t.Text == ";") return;
            }
        }

        private static string ToCamelCase(string snake)
        {
            var sb = new StringBuilder(snake.Length);
            bool upper = false;
            for (int i = 0; i < snake.Length; i++)
            {
                char c = snake[i];
                if (c == '_') { upper = true; continue; }
                sb.Append(upper && sb.Length > 0 ? char.ToUpperInvariant(c) : c);
                upper = false;
            }
            return sb.ToString();
        }

        private static string ToPascalCase(string snake)
        {
            string camel = ToCamelCase(snake);
            return camel.Length == 0 ? camel : char.ToUpperInvariant(camel[0]) + camel[1..];
        }

        private static List<Token> Tokenize(string src, string fileName)
        {
            var list = new List<Token>();
            int i = 0, line = 1, col = 1;
            while (i < src.Length)
            {
                char c = src[i];
                if (c == '\r') { i++; continue; }
                if (c == '\n') { i++; line++; col = 1; continue; }
                if (char.IsWhiteSpace(c)) { i++; col++; continue; }

                // Line comment
                if (c == '/' && i + 1 < src.Length && src[i + 1] == '/')
                {
                    i += 2; col += 2;
                    while (i < src.Length && src[i] != '\n') { i++; col++; }
                    continue;
                }
                // Block comment
                if (c == '/' && i + 1 < src.Length && src[i + 1] == '*')
                {
                    int startLine = line, startCol = col;
                    i += 2; col += 2;
                    bool closed = false;
                    while (i + 1 < src.Length)
                    {
                        if (src[i] == '*' && src[i + 1] == '/') { i += 2; col += 2; closed = true; break; }
                        if (src[i] == '\n') { line++; col = 1; i++; }
                        else { i++; col++; }
                    }
                    if (!closed) throw new GrpcDescriptorSetException($"{fileName}:{startLine}:{startCol}: Unterminated block comment.");
                    continue;
                }

                // String literal
                if (c is '"' or '\'')
                {
                    char quote = c;
                    int startLine = line, startCol = col;
                    i++; col++;
                    var sb = new StringBuilder();
                    bool closed = false;
                    while (i < src.Length)
                    {
                        char ch = src[i++]; col++;
                        if (ch == quote) { closed = true; break; }
                        if (ch == '\n') throw new GrpcDescriptorSetException($"{fileName}:{startLine}:{startCol}: Unterminated string literal.");
                        if (ch == '\\' && i < src.Length)
                        {
                            char esc = src[i++]; col++;
                            sb.Append(esc switch { 'n' => '\n', 'r' => '\r', 't' => '\t', '\\' => '\\', '"' => '"', '\'' => '\'', _ => esc });
                        }
                        else sb.Append(ch);
                    }
                    if (!closed) throw new GrpcDescriptorSetException($"{fileName}:{startLine}:{startCol}: Unterminated string literal.");
                    list.Add(new Token(TokKind.String, sb.ToString(), startLine, startCol));
                    continue;
                }

                // Identifier
                if (char.IsLetter(c) || c == '_')
                {
                    int startCol = col, start = i;
                    while (i < src.Length && (char.IsLetterOrDigit(src[i]) || src[i] == '_')) { i++; col++; }
                    list.Add(new Token(TokKind.Ident, src[start..i], line, startCol));
                    continue;
                }

                // Number (decimal, hex, float)
                if (char.IsDigit(c))
                {
                    int startCol = col, start = i;
                    while (i < src.Length && (char.IsLetterOrDigit(src[i]) || src[i] == '.')) { i++; col++; }
                    list.Add(new Token(TokKind.Number, src[start..i], line, startCol));
                    continue;
                }

                list.Add(new Token(TokKind.Symbol, c.ToString(), line, col));
                i++; col++;
            }
            list.Add(new Token(TokKind.Eof, "<eof>", line, col));
            return list;
        }
    }
}
