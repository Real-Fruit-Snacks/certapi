using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ApiTester.Core;

/// <summary>Cross-platform abstraction over OS and hardware PKI certificate providers
/// (Windows CNG/CAPI Store, PKCS#11 / YubiKey PIV / OpenSC / SoftHSM2, macOS Keychain,
/// and TPM 2.0 platform cryptographic modules).</summary>
public interface ICertificateProvider
{
    string Id { get; }
    string DisplayName { get; }
    string Platform { get; }
    bool IsAvailable { get; }
    string StatusDetail { get; }

    CertificateProviderInfo Probe();
    IReadOnlyList<CertificateInfo> ListCertificates(bool includeMachineStore = false);
    X509Certificate2? FindCertificate(string selector, bool includeMachineStore = false);
}

public sealed record CertificateProviderInfo(
    string Id,
    string DisplayName,
    string Platform,
    bool Available,
    string StatusDetail,
    string? ModulePath = null);

[JsonSerializable(typeof(List<CertificateProviderInfo>))]
[JsonSerializable(typeof(CertificateProviderInfo))]
[JsonSourceGenerationOptions(GenerationMode = JsonSourceGenerationMode.Metadata, WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
internal sealed partial class CertificateProviderJsonContext : JsonSerializerContext { }

/// <summary>Windows CryptoAPI / CNG certificate store provider wrapping
/// <see cref="CertificateStoreService"/> (including smart-card and hardware KSP certificates).</summary>
public sealed class WindowsStoreCertificateProvider : ICertificateProvider
{
    private readonly CertificateStoreService _store;

    public WindowsStoreCertificateProvider(CertificateStoreService? store = null)
    {
        _store = store ?? new CertificateStoreService();
    }

    public string Id => "windows-store";
    public string DisplayName => "Windows Certificate Store (CNG / CAPI / Smart Card)";
    public string Platform => "windows";
    public bool IsAvailable => OperatingSystem.IsWindows();
    public string StatusDetail => IsAvailable
        ? "Ready (CurrentUser\\My and LocalMachine\\My with hardware KSP/smart-card PIN support)"
        : "Unavailable on non-Windows platforms";

    public CertificateProviderInfo Probe() =>
        new(Id, DisplayName, Platform, IsAvailable, StatusDetail);

    public IReadOnlyList<CertificateInfo> ListCertificates(bool includeMachineStore = false) =>
        IsAvailable ? _store.ListClientCertificates(includeMachineStore) : Array.Empty<CertificateInfo>();

    public X509Certificate2? FindCertificate(string selector, bool includeMachineStore = false)
    {
        if (!IsAvailable || string.IsNullOrWhiteSpace(selector)) return null;
        var items = _store.ListClientCertificates(includeMachineStore);
        X509Certificate2? found = null;
        try
        {
            var match = items.FirstOrDefault(c =>
                c.Thumbprint.Equals(selector, StringComparison.OrdinalIgnoreCase) ||
                c.Subject.Contains(selector, StringComparison.OrdinalIgnoreCase));
            if (match is not null)
                found = _store.FindByThumbprint(match.Thumbprint, includeMachineStore);
        }
        finally
        {
            foreach (var item in items) item.Certificate?.Dispose();
        }
        return found;
    }
}

/// <summary>Dynamic PKCS#11 hardware token detector (YubiKey PIV, OpenSC, p11-kit, SoftHSM2).
/// Validates <c>CERTAPI_PKCS11_MODULE</c> or standard local absolute module paths strictly
/// (rejecting relative, drive-relative, and UNC network paths) and probes in a single call.</summary>
public sealed class Pkcs11CertificateProvider : ICertificateProvider
{
    private readonly string? _configuredModule;

    public Pkcs11CertificateProvider(string? modulePath = null)
    {
        _configuredModule = modulePath;
    }

    public string Id => "pkcs11";
    public string DisplayName => "PKCS#11 Hardware Token (YubiKey PIV / OpenSC / SoftHSM2)";
    public string Platform => "cross-platform";

    public string? ResolvedModulePath => ResolveModulePath(_configuredModule);

    public bool IsAvailable => Probe().Available;
    public string StatusDetail => Probe().StatusDetail;

    public CertificateProviderInfo Probe()
    {
        string? path = ResolvedModulePath;
        if (string.IsNullOrWhiteSpace(path))
            return new(Id, DisplayName, Platform, false,
                "No PKCS#11 module detected (set CERTAPI_PKCS11_MODULE or pass --pkcs11-module <path> for YubiKey/OpenSC/SoftHSM2)");

        bool loadable = CanLoadNativeModule(path);
        if (!loadable)
            return new(Id, DisplayName, Platform, false,
                $"PKCS#11 module found but could not be loaded: {path}", path);

        var slots = Pkcs11Signer.TryProbeSlots(path, out string? slotErr);
        string slotSummary = slotErr is not null
            ? $"slot probe note: {slotErr}"
            : slots.Count == 0
                ? "0 active token slots inserted"
                : $"{slots.Count} token slot(s): " + string.Join(", ", slots.Select(s => $"slot {s.SlotId} '{s.TokenLabel}' ({s.Model})"));

        string detail = $"PKCS#11 Cryptoki C_Sign ready ({path}) — {slotSummary}; direct signing via 'token --client-auth private_key_jwt' and 'pki' (Windows SChannel mTLS uses windows-store CNG KSP)";
        return new(Id, DisplayName, Platform, true, detail, path);
    }

    public IReadOnlyList<CertificateInfo> ListCertificates(bool includeMachineStore = false) =>
        Array.Empty<CertificateInfo>();

    public X509Certificate2? FindCertificate(string selector, bool includeMachineStore = false) => null;

    internal static string? ResolveModulePath(string? explicitPath)
    {
        string? envPath = explicitPath ?? Environment.GetEnvironmentVariable("CERTAPI_PKCS11_MODULE");
        if (!string.IsNullOrWhiteSpace(envPath))
        {
            string trimmed = envPath.Trim();
            return IsSafeLocalAbsolutePath(trimmed) && File.Exists(trimmed) ? trimmed : null;
        }

        foreach (string candidate in StandardModulePaths())
        {
            if (IsSafeLocalAbsolutePath(candidate) && File.Exists(candidate)) return candidate;
        }
        return null;
    }

    internal static bool IsSafeLocalAbsolutePath(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        if (!Path.IsPathFullyQualified(path)) return false;
        if (path.StartsWith(@"\\", StringComparison.Ordinal) || path.StartsWith("//", StringComparison.Ordinal))
            return false;
        if (Uri.TryCreate(path, UriKind.Absolute, out var u) && u.IsUnc) return false;
        return true;
    }

    private static IEnumerable<string> StandardModulePaths()
    {
        if (OperatingSystem.IsWindows())
        {
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            string sys = Environment.SystemDirectory;
            if (!string.IsNullOrEmpty(pf))
            {
                yield return Path.Combine(pf, "Yubico", "Yubico PIV Tool", "bin", "libykcs11.dll");
                yield return Path.Combine(pf, "OpenSC Project", "OpenSC", "pkcs11", "opensc-pkcs11.dll");
                yield return Path.Combine(pf, "SoftHSM2", "lib", "softhsm2-x64.dll");
            }
            if (!string.IsNullOrEmpty(pf86))
                yield return Path.Combine(pf86, "OpenSC Project", "OpenSC", "pkcs11", "opensc-pkcs11.dll");
            if (!string.IsNullOrEmpty(sys))
                yield return Path.Combine(sys, "opensc-pkcs11.dll");
        }
        else if (OperatingSystem.IsMacOS())
        {
            yield return "/opt/homebrew/lib/libykcs11.dylib";
            yield return "/usr/local/lib/libykcs11.dylib";
            yield return "/Library/OpenSC/lib/opensc-pkcs11.so";
            yield return "/opt/homebrew/lib/softhsm/libsofthsm2.so";
        }
        else if (OperatingSystem.IsLinux())
        {
            yield return "/usr/lib/x86_64-linux-gnu/libykcs11.so";
            yield return "/usr/lib/aarch64-linux-gnu/libykcs11.so";
            yield return "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so";
            yield return "/usr/lib/x86_64-linux-gnu/p11-kit-proxy.so";
            yield return "/usr/lib/softhsm/libsofthsm2.so";
        }
    }

    private static bool CanLoadNativeModule(string absolutePath)
    {
        if (!IsSafeLocalAbsolutePath(absolutePath) || !File.Exists(absolutePath)) return false;
        if (!NativeLibrary.TryLoad(absolutePath, out IntPtr handle)) return false;
        try
        {
            return NativeLibrary.TryGetExport(handle, "C_GetFunctionList", out _);
        }
        finally
        {
            NativeLibrary.Free(handle);
        }
    }
}

/// <summary>macOS Security.framework / Keychain Services provider (active on macOS hosts).</summary>
public sealed class MacOsKeychainCertificateProvider : ICertificateProvider
{
    public string Id => "macos-keychain";
    public string DisplayName => "macOS Keychain (Security.framework / Secure Enclave)";
    public string Platform => "macos";
    public bool IsAvailable => OperatingSystem.IsMacOS();
    public string StatusDetail => IsAvailable
        ? "Ready (Keychain Services / X509Store CurrentUser\\My and LocalMachine\\My)"
        : "Unavailable on non-macOS platforms";

    public CertificateProviderInfo Probe() =>
        new(Id, DisplayName, Platform, IsAvailable, StatusDetail);

    public IReadOnlyList<CertificateInfo> ListCertificates(bool includeMachineStore = false)
    {
        if (!IsAvailable) return Array.Empty<CertificateInfo>();
        var coll = new X509Certificate2Collection();
        ReadStoreSafe(StoreLocation.CurrentUser, coll);
        if (includeMachineStore) ReadStoreSafe(StoreLocation.LocalMachine, coll);
        return CertificateStoreService.BuildCertificateInfos(coll);
    }

    private static void ReadStoreSafe(StoreLocation loc, X509Certificate2Collection dst)
    {
        try
        {
            using var store = new X509Store(StoreName.My, loc);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            foreach (var cert in store.Certificates)
            {
                if (cert.HasPrivateKey) dst.Add(cert);
                else cert.Dispose();
            }
        }
        catch (CryptographicException) { }
    }

    public X509Certificate2? FindCertificate(string selector, bool includeMachineStore = false)
    {
        if (!IsAvailable || string.IsNullOrWhiteSpace(selector)) return null;
        var items = ListCertificates(includeMachineStore);
        X509Certificate2? match = null;
        foreach (var item in items)
        {
            if (match is null &&
                (item.Thumbprint.Equals(selector, StringComparison.OrdinalIgnoreCase) ||
                 item.Subject.Contains(selector, StringComparison.OrdinalIgnoreCase)))
                match = item.Certificate;
            else
                item.Certificate?.Dispose();
        }
        return match;
    }
}

/// <summary>Hardware TPM 2.0 platform cryptographic provider probe (Windows TPM Base Services
/// <c>tbs.dll</c> + Microsoft Platform Crypto Provider, or Linux <c>/dev/tpmrm0</c>).</summary>
public sealed class Tpm2CertificateProvider : ICertificateProvider
{
    [StructLayout(LayoutKind.Sequential)]
    private struct TpmDeviceInfo
    {
        public uint StructVersion;
        public uint TpmVersion;
        public uint TpmInterfaceType;
        public uint TpmImpRevision;
    }

    [DllImport("tbs.dll", EntryPoint = "Tbsi_GetDeviceInfo")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint TbsiGetDeviceInfo(uint size, out TpmDeviceInfo info);

    public string Id => "tpm2";
    public string DisplayName => "Hardware TPM 2.0 Platform Crypto Provider";
    public string Platform => "windows|linux";

    public bool IsAvailable => Probe().Available;
    public string StatusDetail => Probe().StatusDetail;

    public CertificateProviderInfo Probe()
    {
        bool ok = ProbeTpm(out string detail);
        return new(Id, DisplayName, Platform, ok, detail);
    }

    public IReadOnlyList<CertificateInfo> ListCertificates(bool includeMachineStore = false) =>
        Array.Empty<CertificateInfo>();

    public X509Certificate2? FindCertificate(string selector, bool includeMachineStore = false) => null;

    private static bool ProbeTpm(out string detail)
    {
        if (OperatingSystem.IsWindows())
        {
            try
            {
                uint hr = TbsiGetDeviceInfo((uint)Marshal.SizeOf<TpmDeviceInfo>(), out var info);
                if (hr == 0 && info.TpmVersion == 2)
                {
                    detail = $"TPM 2.0 hardware detected via Windows TBS (impl rev 0x{info.TpmImpRevision:X}); TPM-backed keys are accessed through windows-store Platform Crypto Provider";
                    return true;
                }
                if (hr == 0 && info.TpmVersion == 1)
                {
                    detail = "TPM 1.2 detected (TPM 2.0 required for modern CNG Platform Crypto Provider)";
                    return false;
                }
                detail = $"No active TPM 2.0 reported by Windows TBS (code 0x{hr:X8})";
                return false;
            }
            catch
            {
                detail = "Windows TPM Base Services (tbs.dll) unavailable";
                return false;
            }
        }
        if (OperatingSystem.IsLinux())
        {
            if (File.Exists("/dev/tpmrm0"))
            {
                detail = "Linux TPM 2.0 resource manager detected (/dev/tpmrm0)";
                return true;
            }
            detail = "No /dev/tpmrm0 device detected";
            return false;
        }
        detail = "TPM 2.0 provider not applicable on this OS";
        return false;
    }
}

/// <summary>Registry aggregating all built-in OS and hardware PKI providers in priority order.</summary>
public sealed class CertificateProviderRegistry
{
    private readonly IReadOnlyList<ICertificateProvider> _providers;

    public CertificateProviderRegistry(IEnumerable<ICertificateProvider>? providers = null, string? pkcs11ModulePath = null)
    {
        _providers = providers?.ToList() ?? new List<ICertificateProvider>
        {
            new WindowsStoreCertificateProvider(),
            new Pkcs11CertificateProvider(pkcs11ModulePath),
            new MacOsKeychainCertificateProvider(),
            new Tpm2CertificateProvider()
        };
    }

    public IReadOnlyList<ICertificateProvider> Providers => _providers;

    public List<CertificateProviderInfo> ProbeAll() =>
        _providers.Select(p => p.Probe()).ToList();

    public static string SerializeJson(List<CertificateProviderInfo> providers) =>
        JsonSerializer.Serialize(providers, CertificateProviderJsonContext.Default.ListCertificateProviderInfo);
}
