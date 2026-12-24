#if !CERTAPI_PORTABLE
using System.Runtime.InteropServices;

namespace ApiTester.Cli;

/// <summary>No Microsoft Edge WebView2 Runtime on this machine.</summary>
internal sealed class EdgeRuntimeMissingException : Exception { }

/// <summary>How a navigation ended. <see cref="Status"/> is 0 when the runtime does not report one.</summary>
internal readonly record struct EdgeNavigation(bool Ok, string Error, int Status);

/// <summary>One Microsoft Edge WebView2 page in a window, for <c>certapi browse</c>. It calls the
/// runtime's COM interfaces directly instead of through Microsoft's .NET wrapper, which needs the
/// COM support that Native AOT leaves out. The numbers are positions in each interface's table of
/// methods, in the order WebView2.idl declares them; a published interface never changes.
/// <para>Everything here runs on the thread that owns the window (<see cref="Win32Host"/>), and the
/// callbacks arrive on it.</para></summary>
internal sealed class EdgeView
{
    private static readonly Guid
        IidSettings2 = new("ee9a0f68-f46c-4e32-ac23-ef8cac224d2a"),
        IidController3 = new("f9614724-5d2b-41dc-aef7-73d62b51543b"),
        IidEnvironment6 = new("e59ee362-acbd-4857-9a8e-d3644d9459a9"),
        IidWebView7 = new("79c24d83-09a3-45ae-9418-487f32a58740"),
        IidWebView21 = new("c4980dea-587b-43b9-8143-3ef3bf552d95"),
        IidNavigationCompleted2 = new("fdf8b738-ee1e-4db2-a329-8d7d7b74d792"),
        IidEnvironmentCreated = new("4e8a3389-c9d8-4bd2-b6b5-124fee6cc14d"),
        IidControllerCreated = new("6c4819f3-c9b7-4260-8127-c9f5bde7f68c"),
        IidResourceRequested = new("ab00b74c-15f1-4646-80e8-e76341d25d71"),
        IidNavigationCompleted = new("d33a35bf-1c49-4f98-93ab-006e0533fe1c"),
        IidScriptCompleted = new("49511172-cc67-4bca-9923-137112f4c4cc"),
        IidScriptWithResultCompleted = new("1bb5317b-8238-4c67-a7ff-baf6558f289d"),
        IidCaptureCompleted = new("697e05e9-3d8f-45fa-96f4-8ffe1ededaf5"),
        IidDevToolsCompleted = new("5c4889f0-5ef6-4c5a-952c-d8f1b92d0574"),
        IidPdfCompleted = new("ccf1ef04-fd8e-4d5f-b2de-0983e41b8c36");

    /// <summary>COREWEBVIEW2_WEB_ERROR_STATUS, in order.</summary>
    private static readonly string[] WebErrors =
    [
        "Unknown", "CertificateCommonNameIsIncorrect", "CertificateExpired", "ClientCertificateContainsErrors", "CertificateRevoked",
        "CertificateIsInvalid", "ServerUnreachable", "Timeout", "ErrorHttpInvalidServerResponse", "ConnectionAborted", "ConnectionReset",
        "Disconnected", "CannotConnect", "HostNameNotResolved", "OperationCanceled", "RedirectFailed", "UnexpectedError",
        "ValidAuthenticationCredentialsRequired", "ValidProxyAuthenticationRequired"
    ];

    private readonly nint _environment, _controller, _view;

    private EdgeView(nint environment, nint controller)
    {
        (_environment, _controller) = (environment, controller);
        _view = Com.GetPointer(controller, 25);   // get_CoreWebView2
    }

    /// <summary>Starts the browser and puts a page in <paramref name="window"/>, filling it.</summary>
    public static async Task<EdgeView> OpenAsync(nint window, int width, int height, string profileFolder, string browserArguments)
    {
        // The loader reads this variable over any option passed to it, so an administrator's own
        // value is left in place.
        const string Arguments = "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS";
        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable(Arguments))) Environment.SetEnvironmentVariable(Arguments, browserArguments);

        nint environment = await Com.CallbackAsync(IidEnvironmentCreated, handler =>
        {
            int result = CreateCoreWebView2EnvironmentWithOptions(null, profileFolder, 0, handler);
            if (result == unchecked((int)0x80070002)) throw new EdgeRuntimeMissingException();   // file not found
            return result;
        }, Com.Keep);
        nint controller = await Com.CallbackAsync(IidControllerCreated, handler => Com.Call(environment, 3, window, handler), Com.Keep);

        try
        {
            var view = new EdgeView(environment, controller);
            if (Com.Query(controller, IidController3) is var scaled and not 0)
            {
                Com.Check(Com.Call(scaled, 31, 0));   // put_ShouldDetectMonitorScaleChanges
                Com.Check(Com.CallDouble(scaled, 29, 1.0));   // put_RasterizationScale
                Com.Release(scaled);
            }
            Com.Check(Com.CallRect(controller, 6, new Com.Rect { Right = width, Bottom = height }));   // put_Bounds
            Com.Check(Com.Call(controller, 4, 1));   // put_IsVisible
            nint settings = Com.GetPointer(view._view, 3);
            Com.Check(Com.Call(settings, 8, 0));   // put_AreDefaultScriptDialogsEnabled
            Com.Check(Com.Call(settings, 10, 0));   // put_IsStatusBarEnabled
            Com.Release(settings);
            return view;
        }
        catch
        {
            Com.Call(controller, 24);   // Close: nobody else can end the browser
            throw;
        }
    }

    public string Address => Com.GetString(_view, 4);
    public string Title => Com.GetString(_view, 48);

    public void SetUserAgent(string value)
    {
        nint settings = Com.GetPointer(_view, 3), settings2 = Com.Query(settings, IidSettings2);
        if (settings2 == 0) throw new NotSupportedException("this WebView2 Runtime is too old to set a user agent");
        Com.Check(Com.CallString(settings2, 22, value));
        Com.Release(settings2);
        Com.Release(settings);
    }

    /// <summary>Has <paramref name="answer"/> answer every request the page makes. It must finish
    /// each one with <see cref="Request.Finish"/>.</summary>
    public void AnswerRequests(Func<Request, Task> answer)
    {
        Com.Listen(IidResourceRequested, (_, args) => { answer(new Request(this, args)); }, handler => Com.CallEvent(_view, 55, handler));
        Com.Check(Com.CallString(_view, 57, "*", 0));   // AddWebResourceRequestedFilter, every kind of resource
    }

    /// <summary>Opens <paramref name="address"/> and waits for the page to finish loading.</summary>
    public Task<EdgeNavigation> NavigateAsync(string address, CancellationToken cancel)
    {
        var done = new TaskCompletionSource<EdgeNavigation>(TaskCreationOptions.RunContinuationsAsynchronously);
        Com.Listen(IidNavigationCompleted, (_, args) =>
        {
            int error = Com.GetInt(args, 4), status = 0;
            if (Com.Query(args, IidNavigationCompleted2) is var newer and not 0)
            {
                status = Com.GetInt(newer, 6);
                Com.Release(newer);
            }
            done.TrySetResult(new EdgeNavigation(Com.GetInt(args, 3) != 0,
                error >= 0 && error < WebErrors.Length ? WebErrors[error] : error.ToString(System.Globalization.CultureInfo.InvariantCulture), status));
        }, handler => Com.CallEvent(_view, 15, handler));
        cancel.Register(() => done.TrySetCanceled());
        Com.Check(Com.CallString(_view, 5, address));
        return done.Task;
    }

    /// <summary>The script's result as JSON. An error the script ends with is thrown, except on a runtime
    /// too old to report it, where the result is null.</summary>
    public Task<string> RunScriptAsync(string script)
    {
        nint view = Com.Query(_view, IidWebView21);
        if (view == 0) return Com.CallbackAsync(IidScriptCompleted, handler => Com.CallString(_view, 29, script, handler), Com.Text);
        try { return Com.CallbackAsync(IidScriptWithResultCompleted, handler => Com.CallString(view, 122, script, handler), ScriptResult); }
        finally { Com.Release(view); }
    }

    private static string ScriptResult(nint result)
    {
        if (Com.GetInt(result, 3) != 0) return Com.GetString(result, 4);
        nint thrown = Com.GetPointer(result, 6);
        string error = thrown == 0 ? "" : Com.GetString(thrown, 6);
        Com.Release(thrown);
        throw new CliFailureException("the script failed: " + error);
    }

    /// <summary>A DevTools protocol call's result as JSON.</summary>
    public Task<string> DevToolsAsync(string method, string parameters) =>
        Com.CallbackAsync(IidDevToolsCompleted, handler => Com.CallStrings(_view, 36, method, parameters, handler), Com.Text);

    /// <summary>The visible part of the page as a PNG or JPEG file.</summary>
    public async Task<byte[]> CaptureAsync(bool jpeg)
    {
        nint stream = Com.NewStream([]);
        try
        {
            await Com.CallbackAsync(IidCaptureCompleted, handler => Com.Call(_view, 30, jpeg ? 1 : 0, stream, handler), _ => true);
            return Com.ReadStream(stream);
        }
        finally { Com.Release(stream); }
    }

    public async Task<bool> PrintToPdfAsync(string file, bool landscape)
    {
        nint environment = Com.Query(_environment, IidEnvironment6), view = Com.Query(_view, IidWebView7);
        if (environment == 0 || view == 0) throw new NotSupportedException("this WebView2 Runtime is too old to print to PDF");
        nint settings = Com.GetPointer(environment, 14);   // CreatePrintSettings
        try
        {
            Com.Check(Com.Call(settings, 4, landscape ? 1 : 0));   // put_Orientation
            Com.Check(Com.Call(settings, 20, 1));   // put_ShouldPrintBackgrounds
            return await Com.CallbackAsync(IidPdfCompleted, handler => Com.CallString(view, 80, file, settings, handler), ok => (int)ok != 0);
        }
        finally
        {
            Com.Release(settings);
            Com.Release(view);
            Com.Release(environment);
        }
    }

    public void Close()
    {
        Com.Call(_controller, 24);
        Com.Release(_view);
        Com.Release(_controller);
        // _environment is kept: a request the page still has in flight is answered through it
        // (Request.Respond) after this, and the process ends soon.
    }

    /// <summary>One request the page made, held until it is answered.</summary>
    internal sealed class Request
    {
        private readonly EdgeView _view;
        private readonly nint _args, _deferral;

        public Request(EdgeView view, nint args)
        {
            (_view, _args) = (view, Com.Keep(args));
            _deferral = Com.GetPointer(args, 6);
            nint request = Com.GetPointer(args, 3);
            Address = Com.GetString(request, 3);
            Method = Com.GetString(request, 5);
            if (Com.GetPointer(request, 7) is var content and not 0)
            {
                if (Com.ReadStream(content) is { Length: > 0 } body) Body = body;
                Com.Release(content);
            }
            nint headers = Com.GetPointer(request, 9), each = Com.GetPointer(headers, 8);
            for (bool more = Com.GetInt(each, 4) != 0; more; more = Com.GetInt(each, 5) != 0)
                Headers.Add(Com.GetPair(each, 3));
            Com.Release(each);
            Com.Release(headers);
            Com.Release(request);
        }

        public string Address { get; }
        public string Method { get; }
        public byte[]? Body { get; }
        public List<KeyValuePair<string, string>> Headers { get; } = [];

        /// <param name="headers">"Name: value" lines, separated by CR LF.</param>
        public void Respond(byte[] body, int status, string reason, string headers)
        {
            nint stream = Com.NewStream(body), response = Com.NewResponse(_view._environment, 4, stream, status, reason, headers);
            Com.Check(Com.Call(_args, 5, response));   // put_Response
            Com.Release(response);
            Com.Release(stream);
        }

        /// <summary>Lets the browser carry on, with the response given or, without one, its own.</summary>
        public void Finish()
        {
            Com.Check(Com.Call(_deferral, 3));
            Com.Release(_deferral);
            Com.Release(_args);
        }
    }

    [DllImport("WebView2Loader", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int CreateCoreWebView2EnvironmentWithOptions(string? browserFolder, string profileFolder, nint options, nint handler);

    /// <summary>Calls through a COM interface pointer by position, and the callbacks COM makes to us.</summary>
    private static unsafe class Com
    {
        [StructLayout(LayoutKind.Sequential)]
        public struct Rect { public int Left, Top, Right, Bottom; }

        private static nint Method(nint self, int slot) => (*(nint**)self)[slot];

        public static void Check(int result) => Marshal.ThrowExceptionForHR(result);

        public static int Call(nint self, int slot) => ((delegate* unmanaged<nint, int>)Method(self, slot))(self);
        public static int Call(nint self, int slot, int a) => ((delegate* unmanaged<nint, int, int>)Method(self, slot))(self, a);
        public static int Call(nint self, int slot, nint a) => ((delegate* unmanaged<nint, nint, int>)Method(self, slot))(self, a);
        public static int Call(nint self, int slot, nint a, nint b) => ((delegate* unmanaged<nint, nint, nint, int>)Method(self, slot))(self, a, b);
        public static int Call(nint self, int slot, int a, nint b, nint c) => ((delegate* unmanaged<nint, int, nint, nint, int>)Method(self, slot))(self, a, b, c);
        public static int CallDouble(nint self, int slot, double a) => ((delegate* unmanaged<nint, double, int>)Method(self, slot))(self, a);
        public static int CallRect(nint self, int slot, Rect a) => ((delegate* unmanaged<nint, Rect, int>)Method(self, slot))(self, a);

        public static int CallEvent(nint self, int slot, nint handler)
        {
            long token;
            return ((delegate* unmanaged<nint, nint, long*, int>)Method(self, slot))(self, handler, &token);
        }

        public static int CallString(nint self, int slot, string a)
        {
            fixed (char* pa = a) return ((delegate* unmanaged<nint, char*, int>)Method(self, slot))(self, pa);
        }

        public static int CallString(nint self, int slot, string a, int b)
        {
            fixed (char* pa = a) return ((delegate* unmanaged<nint, char*, int, int>)Method(self, slot))(self, pa, b);
        }

        public static int CallString(nint self, int slot, string a, nint b)
        {
            fixed (char* pa = a) return ((delegate* unmanaged<nint, char*, nint, int>)Method(self, slot))(self, pa, b);
        }

        public static int CallString(nint self, int slot, string a, nint b, nint c)
        {
            fixed (char* pa = a) return ((delegate* unmanaged<nint, char*, nint, nint, int>)Method(self, slot))(self, pa, b, c);
        }

        public static int CallStrings(nint self, int slot, string a, string b, nint c)
        {
            fixed (char* pa = a, pb = b) return ((delegate* unmanaged<nint, char*, char*, nint, int>)Method(self, slot))(self, pa, pb, c);
        }

        public static nint NewResponse(nint self, int slot, nint stream, int status, string reason, string headers)
        {
            nint response;
            fixed (char* pr = reason, ph = headers)
                Check(((delegate* unmanaged<nint, nint, int, char*, char*, nint*, int>)Method(self, slot))(self, stream, status, pr, ph, &response));
            return response;
        }

        public static nint GetPointer(nint self, int slot)
        {
            nint value = 0;
            Check(((delegate* unmanaged<nint, nint*, int>)Method(self, slot))(self, &value));
            return value;
        }

        public static int GetInt(nint self, int slot)
        {
            int value = 0;
            Check(((delegate* unmanaged<nint, int*, int>)Method(self, slot))(self, &value));
            return value;
        }

        public static string GetString(nint self, int slot) => Take(GetPointer(self, slot));

        public static KeyValuePair<string, string> GetPair(nint self, int slot)
        {
            nint a = 0, b = 0;
            Check(((delegate* unmanaged<nint, nint*, nint*, int>)Method(self, slot))(self, &a, &b));
            return new(Take(a), Take(b));
        }

        private static string Take(nint text)
        {
            string value = Text(text);
            Marshal.FreeCoTaskMem(text);
            return value;
        }

        public static string Text(nint text) => Marshal.PtrToStringUni(text) ?? "";

        /// <summary>The object's <paramref name="id"/> interface, or 0 when it has none.</summary>
        public static nint Query(nint self, in Guid id) => Marshal.QueryInterface(self, in id, out nint found) >= 0 ? found : 0;

        public static nint Keep(nint self)
        {
            if (self != 0) Marshal.AddRef(self);
            return self;
        }

        public static void Release(nint self)
        {
            if (self != 0) Marshal.Release(self);
        }

        // ---- IStream ----

        [DllImport("shlwapi.dll", ExactSpelling = true)]
        private static extern nint SHCreateMemStream(byte* data, uint length);

        public static nint NewStream(ReadOnlySpan<byte> bytes)
        {
            nint stream;
            fixed (byte* data = bytes) stream = SHCreateMemStream(data, (uint)bytes.Length);
            return stream != 0 ? stream : throw new OutOfMemoryException();
        }

        /// <summary>The whole stream, from its start when it can go back there.</summary>
        public static byte[] ReadStream(nint stream)
        {
            ((delegate* unmanaged<nint, long, uint, ulong*, int>)Method(stream, 5))(stream, 0, 0, null);   // Seek
            using var all = new MemoryStream();
            byte[] buffer = new byte[64 * 1024];
            while (true)
            {
                uint read = 0;
                fixed (byte* p = buffer) Check(((delegate* unmanaged<nint, byte*, uint, uint*, int>)Method(stream, 3))(stream, p, (uint)buffer.Length, &read));
                if (read == 0) return all.ToArray();
                all.Write(buffer, 0, (int)read);
            }
        }

        // ---- Callbacks: an object with IUnknown's three methods and one Invoke of at most two arguments ----

        [StructLayout(LayoutKind.Sequential)]
        private struct Handler
        {
            public nint* Methods;
            public nint Target;   // GCHandle of the Callback
            public int References;
        }

        private sealed record Callback(Guid Id, Action<nint, nint> Invoke);

        private static readonly nint* HandlerMethods = CreateHandlerMethods();

        private static nint* CreateHandlerMethods()
        {
            nint* table = (nint*)NativeMemory.Alloc(4, (nuint)sizeof(nint));
            table[0] = (nint)(delegate* unmanaged<Handler*, Guid*, nint*, int>)&HandlerQuery;
            table[1] = (nint)(delegate* unmanaged<Handler*, uint>)&HandlerAddRef;
            table[2] = (nint)(delegate* unmanaged<Handler*, uint>)&HandlerRelease;
            table[3] = (nint)(delegate* unmanaged<Handler*, nint, nint, int>)&HandlerInvoke;
            return table;
        }

        [UnmanagedCallersOnly]
        private static int HandlerQuery(Handler* self, Guid* id, nint* result)
        {
            if (*id != ((Callback)GCHandle.FromIntPtr(self->Target).Target!).Id && *id != new Guid("00000000-0000-0000-c000-000000000046"))
            {
                *result = 0;
                return unchecked((int)0x80004002);   // E_NOINTERFACE
            }
            Interlocked.Increment(ref self->References);
            *result = (nint)self;
            return 0;
        }

        [UnmanagedCallersOnly]
        private static uint HandlerAddRef(Handler* self) => (uint)Interlocked.Increment(ref self->References);

        [UnmanagedCallersOnly]
        private static uint HandlerRelease(Handler* self) => ReleaseHandler(self);

        private static uint ReleaseHandler(Handler* self)
        {
            int left = Interlocked.Decrement(ref self->References);
            if (left == 0)
            {
                GCHandle.FromIntPtr(self->Target).Free();
                NativeMemory.Free(self);
            }
            return (uint)left;
        }

        [UnmanagedCallersOnly]
        private static int HandlerInvoke(Handler* self, nint a, nint b)
        {
            // An exception must not cross into the browser's code.
            try { ((Callback)GCHandle.FromIntPtr(self->Target).Target!).Invoke(a, b); return 0; }
            catch (Exception ex) { return ex.HResult < 0 ? ex.HResult : unchecked((int)0x80004005); }
        }

        /// <summary>Passes a new callback object to <paramref name="register"/>, which keeps it for as
        /// long as it needs it.</summary>
        public static void Listen(Guid id, Action<nint, nint> invoke, Func<nint, int> register)
        {
            Handler* handler = (Handler*)NativeMemory.Alloc((nuint)sizeof(Handler));
            *handler = new Handler { Methods = HandlerMethods, Target = GCHandle.ToIntPtr(GCHandle.Alloc(new Callback(id, invoke))), References = 1 };
            try { Check(register((nint)handler)); }
            finally { ReleaseHandler(handler); }
        }

        /// <summary>Starts an operation that reports back once, with an HRESULT and one value.</summary>
        public static Task<T> CallbackAsync<T>(Guid id, Func<nint, int> start, Func<nint, T> value)
        {
            var done = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
            Listen(id, (result, argument) =>
            {
                if ((int)result < 0) done.TrySetException(Marshal.GetExceptionForHR((int)result)!);
                else
                    try { done.TrySetResult(value(argument)); }
                    catch (CliFailureException ex) { done.TrySetException(ex); }
            }, start);
            return done.Task;
        }
    }
}
#endif
