using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.Json;
using Microsoft.Win32;

namespace ApiTester.Core;

/// <summary>The Windows proxy setting of one user: whether a proxy is on, which one, and what goes
/// around it. Null is a value that is not there; setting null removes it.</summary>
internal interface ISystemProxyValues
{
    int? Enable { get; set; }
    string? Server { get; set; }
    string? Override { get; set; }

    /// <summary>Tells running programs to read the setting again.</summary>
    void Announce();
}

/// <summary>The real one, under HKCU.</summary>
[SupportedOSPlatform("windows")]
internal sealed class RegistryProxyValues : ISystemProxyValues
{
    private const string RegPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const int InternetOptionSettingsChanged = 39;
    private const int InternetOptionRefresh = 37;

    [DllImport("wininet.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);

    public int? Enable
    {
        get => Read("ProxyEnable") is int i ? i : null;
        set => Write("ProxyEnable", value, RegistryValueKind.DWord);
    }

    public string? Server
    {
        get => Read("ProxyServer") as string;
        set => Write("ProxyServer", value, RegistryValueKind.String);
    }

    public string? Override
    {
        get => Read("ProxyOverride") as string;
        set => Write("ProxyOverride", value, RegistryValueKind.String);
    }

    public void Announce()
    {
        try
        {
            InternetSetOption(IntPtr.Zero, InternetOptionSettingsChanged, IntPtr.Zero, 0);
            InternetSetOption(IntPtr.Zero, InternetOptionRefresh, IntPtr.Zero, 0);
        }
        catch { /* programs read the setting again when they start */ }
    }

    private static object? Read(string name)
    {
        using var key = Registry.CurrentUser.OpenSubKey(RegPath);
        return key?.GetValue(name);
    }

    private static void Write(string name, object? value, RegistryValueKind kind)
    {
        using var key = Registry.CurrentUser.OpenSubKey(RegPath, writable: true)
            ?? throw new InvalidOperationException($"Cannot open HKCU\\{RegPath}.");
        if (value is null) key.DeleteValue(name, throwOnMissingValue: false);
        else key.SetValue(name, value, kind);
    }
}

/// <summary>What the proxy setting was before <c>mitm --system-proxy</c> changed it, on disk while the
/// change is in place. A run that is killed cannot put the setting back, and every program that uses
/// it is then offline: the next run finds this file and does it instead.</summary>
internal sealed record SystemProxyRecord(int Port, int? Enable, string? Server, string? Override)
{
    public static string DefaultPath => Path.Combine(
        Environment.GetEnvironmentVariable("LOCALAPPDATA") is { } folder && Path.IsPathFullyQualified(folder)
            ? folder
            : Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "CertApiTester", "mitm-system-proxy.json");

    public void Write(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        using var buffer = new MemoryStream();
        using (var w = new Utf8JsonWriter(buffer))
        {
            w.WriteStartObject();
            w.WriteNumber("port", Port);
            if (Enable is { } enable) w.WriteNumber("enable", enable);
            if (Server is not null) w.WriteString("server", Server);
            if (Override is not null) w.WriteString("override", Override);
            w.WriteEndObject();
        }
        string temporary = path + ".tmp";
        File.WriteAllBytes(temporary, buffer.ToArray());
        File.Move(temporary, path, overwrite: true);
    }

    /// <summary>The record at <paramref name="path"/>, or null when there is none that can be used.</summary>
    public static SystemProxyRecord? Read(string path)
    {
        try
        {
            if (!File.Exists(path)) return null;
            using var doc = JsonDocument.Parse(File.ReadAllBytes(path));
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("port", out var port) || !port.TryGetInt32(out int number)) return null;
            string? Text(string name) => root.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
            return new SystemProxyRecord(number,
                root.TryGetProperty("enable", out var e) && e.TryGetInt32(out int enable) ? enable : null,
                Text("server"), Text("override"));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidOperationException) { return null; }
    }

    public static void Delete(string path)
    {
        try { File.Delete(path); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* it names a setting that is no longer in place, so it is ignored */ }
    }

    /// <summary>Whether a program on this machine accepts connections on <paramref name="port"/>.</summary>
    public static bool Listening(int port)
    {
        try { return IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(l => l.Port == port); }
        catch (NetworkInformationException) { return true; }   // unknown: leave things as they are
    }
}
