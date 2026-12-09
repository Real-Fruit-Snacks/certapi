using System.Formats.Asn1;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace ApiTester.Core;

public enum Pkcs11KeyType
{
    Unknown = 0,
    Rsa = 1,
    Ec = 2
}

public sealed record Pkcs11SlotInfo(
    ulong SlotId,
    string TokenLabel,
    string Manufacturer,
    string Model,
    string SerialNumber,
    bool LoginRequired,
    bool ProtectedAuthPath);

public sealed record Pkcs11TokenObject(
    ulong SlotId,
    ulong CertHandle,
    ulong PrivateKeyHandle,
    string Label,
    string IdHex,
    Pkcs11KeyType KeyType,
    string Subject,
    string Thumbprint,
    byte[] CertificateDer);

public sealed record Pkcs11Mechanism(
    uint MechanismType,
    byte[]? ParameterBytes = null)
{
    public const uint CkmRsaPkcs = 0x00000001;
    public const uint CkmRsaPkcsPss = 0x0000000D;
    public const uint CkmEcdsa = 0x00001041;
}

/// <summary>Abstraction over a loaded PKCS#11 Cryptoki module (<c>C_GetFunctionList</c>,
/// <c>C_GetSlotList</c>, <c>C_GetTokenInfo</c>, <c>C_OpenSession</c>, <c>C_Login</c>,
/// <c>C_FindObjects*</c>, <c>C_SignInit</c>, <c>C_Sign</c>). Allows unit testing hardware-backed
/// non-extractable key signing without requiring a physical YubiKey or SoftHSM2 DLL.</summary>
public interface IPkcs11Api : IDisposable
{
    IReadOnlyList<Pkcs11SlotInfo> ListSlots(bool tokenPresentOnly = true);
    IReadOnlyList<Pkcs11TokenObject> ListObjects(ulong slotId, string? pin = null);
    ulong OpenSession(ulong slotId, string? pin = null);
    void CloseSession(ulong sessionHandle);
    byte[] Sign(ulong sessionHandle, ulong keyHandle, Pkcs11Mechanism mechanism, ReadOnlySpan<byte> data);
}

/// <summary>Hardware-backed PKCS#11 signing handle pairing a public <see cref="X509Certificate2"/>
/// with a non-extractable <see cref="Pkcs11Rsa"/> or <see cref="Pkcs11ECDsa"/> signer whose
/// private key never leaves the token.</summary>
public sealed class Pkcs11SigningContext : IDisposable
{
    private readonly IPkcs11Api _api;
    private readonly bool _ownsApi;
    private readonly ulong _sessionHandle;
    private int _disposed;

    public X509Certificate2 PublicCertificate { get; }
    public AsymmetricAlgorithm Signer { get; }
    public Pkcs11TokenObject ObjectInfo { get; }

    internal Pkcs11SigningContext(
        IPkcs11Api api,
        bool ownsApi,
        ulong sessionHandle,
        Pkcs11TokenObject objectInfo,
        X509Certificate2 publicCertificate,
        AsymmetricAlgorithm signer)
    {
        _api = api;
        _ownsApi = ownsApi;
        _sessionHandle = sessionHandle;
        ObjectInfo = objectInfo;
        PublicCertificate = publicCertificate;
        Signer = signer;
    }

    public X509SignatureGenerator CreateSignatureGenerator() => Signer switch
    {
        RSA rsa => X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1),
        ECDsa ec => X509SignatureGenerator.CreateForECDsa(ec),
        _ => throw new NotSupportedException($"Unsupported PKCS#11 key algorithm: {Signer.GetType().Name}")
    };

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try { Signer.Dispose(); } catch { }
        try { PublicCertificate.Dispose(); } catch { }
        try { _api.CloseSession(_sessionHandle); } catch { }
        if (_ownsApi)
            try { _api.Dispose(); } catch { }
    }
}

/// <summary>High-level factory for opening PKCS#11 Cryptoki modules and binding non-extractable
/// RSA/ECDSA signing handles to <see cref="Pkcs11Rsa"/> / <see cref="Pkcs11ECDsa"/>.</summary>
public static class Pkcs11Signer
{
    public static Pkcs11SigningContext Open(
        string modulePath,
        ulong? slotId = null,
        string? label = null,
        string? pin = null)
    {
        var api = new NativePkcs11Api(modulePath);
        try
        {
            return Open(api, ownsApi: true, slotId, label, pin);
        }
        catch
        {
            api.Dispose();
            throw;
        }
    }

    public static Pkcs11SigningContext Open(
        IPkcs11Api api,
        bool ownsApi,
        ulong? slotId = null,
        string? label = null,
        string? pin = null)
    {
        var slots = api.ListSlots(tokenPresentOnly: true);
        if (slots.Count == 0)
            throw new CryptographicException("No PKCS#11 token slots found in the loaded module.");

        ulong chosenSlot;
        if (slotId is { } explicitSlot)
        {
            if (!slots.Any(s => s.SlotId == explicitSlot))
                throw new CryptographicException($"PKCS#11 slot {explicitSlot} was not found (available: {string.Join(", ", slots.Select(s => s.SlotId))}).");
            chosenSlot = explicitSlot;
        }
        else
        {
            chosenSlot = slots[0].SlotId;
        }

        var objects = api.ListObjects(chosenSlot, pin);
        if (objects.Count == 0)
            throw new CryptographicException($"No X.509 certificate + private key pairs found on PKCS#11 slot {chosenSlot}.");

        Pkcs11TokenObject match;
        if (!string.IsNullOrWhiteSpace(label))
        {
            var matched = objects.Where(o =>
                o.Label.Equals(label, StringComparison.OrdinalIgnoreCase) ||
                o.IdHex.Equals(label, StringComparison.OrdinalIgnoreCase) ||
                o.Thumbprint.Equals(label, StringComparison.OrdinalIgnoreCase) ||
                o.Subject.Contains(label, StringComparison.OrdinalIgnoreCase)).ToList();
            if (matched.Count == 0)
                throw new CryptographicException($"No PKCS#11 signing key matching '{label}' on slot {chosenSlot}.");
            if (matched.Count > 1)
                throw new CryptographicException($"'{label}' matched {matched.Count} PKCS#11 objects on slot {chosenSlot}; specify the exact CKA_LABEL or thumbprint.");
            match = matched[0];
        }
        else
        {
            match = objects[0];
        }

        ulong session = api.OpenSession(chosenSlot, pin);
        X509Certificate2? cert = null;
        AsymmetricAlgorithm? signer = null;
        try
        {
            cert = X509CertificateLoader.LoadCertificate(match.CertificateDer);
            if (match.KeyType == Pkcs11KeyType.Rsa || cert.GetRSAPublicKey() is not null)
            {
                using var pubRsa = cert.GetRSAPublicKey()
                    ?? throw new CryptographicException("PKCS#11 certificate does not contain an RSA public key.");
                signer = new Pkcs11Rsa(api, session, match.PrivateKeyHandle, pubRsa.ExportParameters(false));
            }
            else if (match.KeyType == Pkcs11KeyType.Ec || cert.GetECDsaPublicKey() is not null)
            {
                using var pubEc = cert.GetECDsaPublicKey()
                    ?? throw new CryptographicException("PKCS#11 certificate does not contain an ECDSA public key.");
                signer = new Pkcs11ECDsa(api, session, match.PrivateKeyHandle, pubEc.ExportParameters(false));
            }
            else
            {
                throw new NotSupportedException($"Unsupported PKCS#11 key type '{match.KeyType}'.");
            }

            return new Pkcs11SigningContext(api, ownsApi, session, match, cert, signer);
        }
        catch
        {
            signer?.Dispose();
            cert?.Dispose();
            try { api.CloseSession(session); } catch { }
            throw;
        }
    }

    public static IReadOnlyList<Pkcs11SlotInfo> TryProbeSlots(string modulePath, out string? error)
    {
        error = null;
        try
        {
            using var api = new NativePkcs11Api(modulePath);
            return api.ListSlots(tokenPresentOnly: true);
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return Array.Empty<Pkcs11SlotInfo>();
        }
    }

    /// <summary>RFC 8017 §9.2 ASN.1 DER DigestInfo prefixes prepended before raw <c>CKM_RSA_PKCS</c> signing.</summary>
    internal static byte[] WrapDigestInfo(ReadOnlySpan<byte> hash, HashAlgorithmName hashAlgorithm)
    {
        ReadOnlySpan<byte> prefix = hashAlgorithm.Name?.ToUpperInvariant() switch
        {
            "SHA256" => new byte[] { 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20 },
            "SHA384" => new byte[] { 0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30 },
            "SHA512" => new byte[] { 0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40 },
            "SHA1" => new byte[] { 0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14 },
            _ => throw new NotSupportedException($"Unsupported RSA hash algorithm '{hashAlgorithm.Name}'.")
        };
        byte[] result = new byte[prefix.Length + hash.Length];
        prefix.CopyTo(result);
        hash.CopyTo(result.AsSpan(prefix.Length));
        return result;
    }

    /// <summary>Builds platform-ABI <c>CK_RSA_PKCS_PSS_PARAMS</c> bytes (<c>uint[3]</c> on Windows LLP64,
    /// <c>ulong[3]</c> on Unix LP64).</summary>
    internal static byte[] BuildPssParams(HashAlgorithmName hashAlgorithm)
    {
        (uint hashMech, uint mgf, uint sLen) = hashAlgorithm.Name?.ToUpperInvariant() switch
        {
            "SHA256" => (0x00000250u, 0x00000002u, 32u), // CKM_SHA256, CKG_MGF1_SHA256
            "SHA384" => (0x00000260u, 0x00000003u, 48u), // CKM_SHA384, CKG_MGF1_SHA384
            "SHA512" => (0x00000270u, 0x00000004u, 64u), // CKM_SHA512, CKG_MGF1_SHA512
            "SHA1" => (0x00000220u, 0x00000001u, 20u),   // CKM_SHA_1, CKG_MGF1_SHA1
            _ => throw new NotSupportedException($"Unsupported RSA-PSS hash algorithm '{hashAlgorithm.Name}'.")
        };
        if (OperatingSystem.IsWindows())
        {
            byte[] buf = new byte[12];
            BitConverter.TryWriteBytes(buf.AsSpan(0, 4), hashMech);
            BitConverter.TryWriteBytes(buf.AsSpan(4, 4), mgf);
            BitConverter.TryWriteBytes(buf.AsSpan(8, 4), sLen);
            return buf;
        }
        else
        {
            byte[] buf = new byte[24];
            BitConverter.TryWriteBytes(buf.AsSpan(0, 8), (ulong)hashMech);
            BitConverter.TryWriteBytes(buf.AsSpan(8, 8), (ulong)mgf);
            BitConverter.TryWriteBytes(buf.AsSpan(16, 8), (ulong)sLen);
            return buf;
        }
    }

    /// <summary>Converts PKCS#11 IEEE-P1363 <c>r || s</c> ECDSA signature bytes to RFC 3279 ASN.1 DER
    /// <c>SEQUENCE { INTEGER r, INTEGER s }</c>.</summary>
    internal static byte[] IeeeP1363ToDer(ReadOnlySpan<byte> ieee)
    {
        if (ieee.Length == 0 || (ieee.Length & 1) != 0)
            throw new CryptographicException($"Invalid IEEE-P1363 ECDSA signature length ({ieee.Length}).");
        int half = ieee.Length / 2;
        var r = new BigInteger(ieee[..half], isUnsigned: true, isBigEndian: true);
        var s = new BigInteger(ieee[half..], isUnsigned: true, isBigEndian: true);
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence())
        {
            w.WriteInteger(r);
            w.WriteInteger(s);
        }
        return w.Encode();
    }
}

/// <summary>Non-extractable <see cref="RSA"/> implementation delegating <c>SignHash</c> directly to
/// PKCS#11 <c>C_SignInit</c> + <c>C_Sign</c>. Calling <c>ExportParameters(true)</c> always throws
/// <see cref="CryptographicException"/>.</summary>
public sealed class Pkcs11Rsa : RSA
{
    private readonly IPkcs11Api _api;
    private readonly ulong _sessionHandle;
    private readonly ulong _keyHandle;
    private readonly RSAParameters _publicParams;

    public Pkcs11Rsa(IPkcs11Api api, ulong sessionHandle, ulong keyHandle, RSAParameters publicParameters)
    {
        _api = api ?? throw new ArgumentNullException(nameof(api));
        _sessionHandle = sessionHandle;
        _keyHandle = keyHandle;
        if (publicParameters.Modulus is null || publicParameters.Exponent is null)
            throw new ArgumentException("Public RSA parameters (Modulus and Exponent) are required.", nameof(publicParameters));
        _publicParams = new RSAParameters
        {
            Modulus = (byte[])publicParameters.Modulus.Clone(),
            Exponent = (byte[])publicParameters.Exponent.Clone()
        };
        KeySizeValue = _publicParams.Modulus.Length * 8;
        LegalKeySizesValue = new[] { new KeySizes(1024, 8192, 64) };
    }

    public override RSAParameters ExportParameters(bool includePrivateParameters)
    {
        if (includePrivateParameters)
            throw new CryptographicException("PKCS#11 hardware private key is non-extractable.");
        return new RSAParameters
        {
            Modulus = (byte[])_publicParams.Modulus!.Clone(),
            Exponent = (byte[])_publicParams.Exponent!.Clone()
        };
    }

    public override void ImportParameters(RSAParameters parameters) =>
        throw new NotSupportedException("Cannot import parameters into a hardware PKCS#11 key.");

    public override byte[] SignHash(byte[] hash, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding)
    {
        ArgumentNullException.ThrowIfNull(hash);
        if (padding == RSASignaturePadding.Pkcs1)
        {
            byte[] digestInfo = Pkcs11Signer.WrapDigestInfo(hash, hashAlgorithm);
            return _api.Sign(_sessionHandle, _keyHandle, new Pkcs11Mechanism(Pkcs11Mechanism.CkmRsaPkcs), digestInfo);
        }
        if (padding == RSASignaturePadding.Pss)
        {
            byte[] pssParams = Pkcs11Signer.BuildPssParams(hashAlgorithm);
            return _api.Sign(_sessionHandle, _keyHandle, new Pkcs11Mechanism(Pkcs11Mechanism.CkmRsaPkcsPss, pssParams), hash);
        }
        throw new NotSupportedException($"Unsupported RSA signature padding '{padding}'.");
    }

    public override bool VerifyHash(byte[] hash, byte[] signature, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding)
    {
        using var pub = RSA.Create();
        pub.ImportParameters(_publicParams);
        return pub.VerifyHash(hash, signature, hashAlgorithm, padding);
    }

    protected override byte[] HashData(byte[] data, int offset, int count, HashAlgorithmName hashAlgorithm) =>
        ComputeHash(data.AsSpan(offset, count), hashAlgorithm);

    protected override byte[] HashData(Stream data, HashAlgorithmName hashAlgorithm)
    {
        using var hasher = IncrementalHash.CreateHash(hashAlgorithm);
        byte[] buf = new byte[4096];
        int n;
        while ((n = data.Read(buf, 0, buf.Length)) > 0)
            hasher.AppendData(buf, 0, n);
        return hasher.GetHashAndReset();
    }

    private static byte[] ComputeHash(ReadOnlySpan<byte> data, HashAlgorithmName alg) => alg.Name?.ToUpperInvariant() switch
    {
        "SHA256" => SHA256.HashData(data),
        "SHA384" => SHA384.HashData(data),
        "SHA512" => SHA512.HashData(data),
        "SHA1" => SHA1.HashData(data),
        _ => throw new NotSupportedException($"Unsupported hash algorithm '{alg.Name}'.")
    };
}

/// <summary>Non-extractable <see cref="ECDsa"/> implementation delegating <c>SignHash</c> directly to
/// PKCS#11 <c>CKM_ECDSA</c> (<c>C_SignInit</c> + <c>C_Sign</c>), supporting both IEEE-P1363 (JWT)
/// and RFC 3279 ASN.1 DER (X.509 / CRL / OCSP) signature formats.</summary>
public sealed class Pkcs11ECDsa : ECDsa
{
    private readonly IPkcs11Api _api;
    private readonly ulong _sessionHandle;
    private readonly ulong _keyHandle;
    private readonly ECParameters _publicParams;

    public Pkcs11ECDsa(IPkcs11Api api, ulong sessionHandle, ulong keyHandle, ECParameters publicParameters)
    {
        _api = api ?? throw new ArgumentNullException(nameof(api));
        _sessionHandle = sessionHandle;
        _keyHandle = keyHandle;
        _publicParams = new ECParameters
        {
            Curve = publicParameters.Curve,
            Q = new ECPoint
            {
                X = publicParameters.Q.X is null ? null : (byte[])publicParameters.Q.X.Clone(),
                Y = publicParameters.Q.Y is null ? null : (byte[])publicParameters.Q.Y.Clone()
            }
        };
        KeySizeValue = (_publicParams.Q.X?.Length ?? 32) * 8;
        LegalKeySizesValue = new[] { new KeySizes(256, 521, 1) };
    }

    public override ECParameters ExportParameters(bool includePrivateParameters)
    {
        if (includePrivateParameters)
            throw new CryptographicException("PKCS#11 hardware private key is non-extractable.");
        return new ECParameters
        {
            Curve = _publicParams.Curve,
            Q = new ECPoint
            {
                X = _publicParams.Q.X is null ? null : (byte[])_publicParams.Q.X.Clone(),
                Y = _publicParams.Q.Y is null ? null : (byte[])_publicParams.Q.Y.Clone()
            }
        };
    }

    public override void ImportParameters(ECParameters parameters) =>
        throw new NotSupportedException("Cannot import parameters into a hardware PKCS#11 key.");

    public override byte[] SignHash(byte[] hash)
    {
        ArgumentNullException.ThrowIfNull(hash);
        // ECDsa.SignHash(byte[]) returns IEEE-P1363 r||s; .NET's base ECDsa handles converting
        // to DSASignatureFormat.Rfc3279DerSequence automatically for X.509 / CRL / OCSP callers.
        return _api.Sign(_sessionHandle, _keyHandle, new Pkcs11Mechanism(Pkcs11Mechanism.CkmEcdsa), hash);
    }

    public override bool TrySignHash(ReadOnlySpan<byte> hash, Span<byte> destination, out int bytesWritten)
    {
        byte[] ieee = _api.Sign(_sessionHandle, _keyHandle, new Pkcs11Mechanism(Pkcs11Mechanism.CkmEcdsa), hash);
        if (ieee.Length > destination.Length)
        {
            bytesWritten = 0;
            return false;
        }
        ieee.CopyTo(destination);
        bytesWritten = ieee.Length;
        return true;
    }

    public override bool VerifyHash(byte[] hash, byte[] signature)
    {
        using var pub = ECDsa.Create();
        pub.ImportParameters(_publicParams);
        return pub.VerifyHash(hash, signature);
    }

    protected override byte[] HashData(byte[] data, int offset, int count, HashAlgorithmName hashAlgorithm) =>
        hashAlgorithm.Name?.ToUpperInvariant() switch
        {
            "SHA256" => SHA256.HashData(data.AsSpan(offset, count)),
            "SHA384" => SHA384.HashData(data.AsSpan(offset, count)),
            "SHA512" => SHA512.HashData(data.AsSpan(offset, count)),
            "SHA1" => SHA1.HashData(data.AsSpan(offset, count)),
            _ => throw new NotSupportedException($"Unsupported ECDSA hash algorithm '{hashAlgorithm.Name}'.")
        };

    protected override byte[] HashData(Stream data, HashAlgorithmName hashAlgorithm)
    {
        using var hasher = IncrementalHash.CreateHash(hashAlgorithm);
        byte[] buf = new byte[4096];
        int n;
        while ((n = data.Read(buf, 0, buf.Length)) > 0)
            hasher.AppendData(buf, 0, n);
        return hasher.GetHashAndReset();
    }
}

/// <summary>Zero-dependency native PKCS#11 Cryptoki v2.40/3.0 dynamic loader using
/// <see cref="NativeLibrary"/> and Native AOT-safe unmanaged function pointers. Handles the
/// Windows x64 LLP64 (<c>Pack = 1</c>, 32-bit <c>uint</c> <c>CK_ULONG</c>) ABI as well as LP64
/// Unix (<c>nuint</c> <c>CK_ULONG</c>) cleanly.</summary>
public sealed unsafe class NativePkcs11Api : IPkcs11Api
{
    private const uint CkrOk = 0x00000000;
    private const uint CkrUserAlreadyLoggedIn = 0x00000100;
    private const uint CkrCryptokiAlreadyInitialized = 0x00000191;

    private const uint CkfOsLockingOk = 0x00000002;
    private const uint CkfSerialSession = 0x00000004;
    private const uint CkfLoginRequired = 0x00000004;
    private const uint CkfProtectedAuthPath = 0x00000100;
    private const uint CkuUser = 1;

    private const uint CkaClass = 0x00000000;
    private const uint CkaLabel = 0x00000003;
    private const uint CkaValue = 0x00000011;
    private const uint CkaCertificateType = 0x00000080;
    private const uint CkaKeyType = 0x00000100;
    private const uint CkaId = 0x00000102;

    private const uint CkoCertificate = 0x00000001;
    private const uint CkoPrivateKey = 0x00000003;
    private const uint CkcX509 = 0x00000000;
    private const uint CkkRsa = 0x00000000;
    private const uint CkkEc = 0x00000003;

    // Function indices inside CK_FUNCTION_LIST right after CK_VERSION (2 bytes).
    // Standard Cryptoki v2.40 order (0-based pointer slot after CK_VERSION):
    private const int FnInitialize = 0;
    private const int FnFinalize = 1;
    private const int FnGetSlotList = 4;
    private const int FnGetTokenInfo = 6;
    private const int FnOpenSession = 12;
    private const int FnCloseSession = 13;
    private const int FnLogin = 18;
    private const int FnGetAttributeValue = 24;
    private const int FnFindObjectsInit = 26;
    private const int FnFindObjects = 27;
    private const int FnFindObjectsFinal = 28;
    private const int FnSignInit = 42;
    private const int FnSign = 43;

    private readonly object _gate = new();
    private readonly IntPtr _libHandle;
    private readonly byte* _fnBase;
    private readonly bool _isWindows;
    private readonly bool _weInitialized;
    private int _disposed;

    private IntPtr GetFn(int index) =>
        Unsafe.ReadUnaligned<IntPtr>(_fnBase + (index * IntPtr.Size));

    public NativePkcs11Api(string modulePath)
    {
        if (!Pkcs11CertificateProvider.IsSafeLocalAbsolutePath(modulePath))
            throw new ArgumentException($"PKCS#11 module path must be a safe local absolute path (no relative or UNC paths): '{modulePath}'.", nameof(modulePath));
        if (!File.Exists(modulePath))
            throw new FileNotFoundException($"PKCS#11 module not found: '{modulePath}'.", modulePath);

        _isWindows = OperatingSystem.IsWindows();
        _libHandle = NativeLibrary.Load(modulePath);
        try
        {
            if (!NativeLibrary.TryGetExport(_libHandle, "C_GetFunctionList", out IntPtr getFnPtr))
                throw new CryptographicException($"PKCS#11 module '{modulePath}' does not export C_GetFunctionList.");

            IntPtr fnListPtr = IntPtr.Zero;
            ulong rv;
            if (_isWindows)
            {
                var getFnList = (delegate* unmanaged[Cdecl]<IntPtr*, uint>)getFnPtr;
                rv = getFnList(&fnListPtr);
            }
            else
            {
                var getFnList = (delegate* unmanaged[Cdecl]<IntPtr*, nuint>)getFnPtr;
                rv = getFnList(&fnListPtr);
            }
            if (rv != CkrOk || fnListPtr == IntPtr.Zero)
                throw new CryptographicException($"C_GetFunctionList failed with CKR 0x{rv:X8}.");

            // Windows uses Pack=1 so CK_FUNCTION_LIST pointers start at byte offset 2 right after
            // CK_VERSION (2 bytes); Unix LP64 aligns pointers to IntPtr.Size (offset 8 on 64-bit).
            int ptrOffset = _isWindows ? 2 : IntPtr.Size;
            _fnBase = (byte*)fnListPtr + ptrOffset;

            // Call C_Initialize with CKF_OS_LOCKING_OK.
            if (_isWindows)
            {
                CkInitializeArgsWin initArgs = new() { Flags = CkfOsLockingOk };
                var cInit = (delegate* unmanaged[Cdecl]<void*, uint>)GetFn(FnInitialize);
                rv = cInit(&initArgs);
            }
            else
            {
                CkInitializeArgsUnix initArgs = new() { Flags = CkfOsLockingOk };
                var cInit = (delegate* unmanaged[Cdecl]<void*, nuint>)GetFn(FnInitialize);
                rv = cInit(&initArgs);
            }

            if (rv == CkrOk)
                _weInitialized = true;
            else if (rv != CkrCryptokiAlreadyInitialized)
                throw new CryptographicException($"C_Initialize failed with CKR 0x{rv:X8}.");
        }
        catch
        {
            NativeLibrary.Free(_libHandle);
            throw;
        }
    }

    public IReadOnlyList<Pkcs11SlotInfo> ListSlots(bool tokenPresentOnly = true)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        lock (_gate)
        {
            byte present = tokenPresentOnly ? (byte)1 : (byte)0;
            var result = new List<Pkcs11SlotInfo>();
            if (_isWindows)
            {
                var getSlots = (delegate* unmanaged[Cdecl]<byte, uint*, uint*, uint>)GetFn(FnGetSlotList);
                uint count = 0;
                uint rv = getSlots(present, null, &count);
                CheckRv("C_GetSlotList(count)", rv);
                if (count == 0) return result;
                if (count > 4096) throw new CryptographicException($"PKCS#11 module reported invalid slot count ({count}).");
                uint[] slots = new uint[count];
                fixed (uint* pSlots = slots)
                {
                    rv = getSlots(present, pSlots, &count);
                    CheckRv("C_GetSlotList", rv);
                }
                for (int i = 0; i < count; i++)
                    result.Add(ReadTokenInfoWin(slots[i]));
            }
            else
            {
                var getSlots = (delegate* unmanaged[Cdecl]<byte, nuint*, nuint*, nuint>)GetFn(FnGetSlotList);
                nuint count = 0;
                nuint rv = getSlots(present, null, &count);
                CheckRv("C_GetSlotList(count)", rv);
                if (count == 0) return result;
                if (count > 4096) throw new CryptographicException($"PKCS#11 module reported invalid slot count ({count}).");
                nuint[] slots = new nuint[(int)count];
                fixed (nuint* pSlots = slots)
                {
                    rv = getSlots(present, pSlots, &count);
                    CheckRv("C_GetSlotList", rv);
                }
                for (int i = 0; i < (int)count; i++)
                    result.Add(ReadTokenInfoUnix(slots[i]));
            }
            return result;
        }
    }

    public IReadOnlyList<Pkcs11TokenObject> ListObjects(ulong slotId, string? pin = null)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ulong session = OpenSession(slotId, pin);
        try
        {
            lock (_gate)
            {
                var certs = FindHandlesLocked(session, CkoCertificate);
                var keys = FindHandlesLocked(session, CkoPrivateKey);
                var keyEntries = new List<(ulong Handle, byte[] Id, string Label, Pkcs11KeyType KeyType)>();
                foreach (ulong kh in keys)
                {
                    byte[] id = GetAttributeBytesLocked(session, kh, CkaId) ?? Array.Empty<byte>();
                    string lbl = DecodeUtf8Trim(GetAttributeBytesLocked(session, kh, CkaLabel));
                    uint kt = ReadUlongAttrLocked(session, kh, CkaKeyType);
                    Pkcs11KeyType parsedKt = kt == CkkRsa ? Pkcs11KeyType.Rsa : kt == CkkEc ? Pkcs11KeyType.Ec : Pkcs11KeyType.Unknown;
                    keyEntries.Add((kh, id, lbl, parsedKt));
                }

                var result = new List<Pkcs11TokenObject>();
                foreach (ulong ch in certs)
                {
                    uint certType = ReadUlongAttrLocked(session, ch, CkaCertificateType);
                    if (certType != CkcX509) continue;
                    byte[]? der = GetAttributeBytesLocked(session, ch, CkaValue);
                    if (der is null || der.Length == 0) continue;
                    byte[] cid = GetAttributeBytesLocked(session, ch, CkaId) ?? Array.Empty<byte>();
                    string clbl = DecodeUtf8Trim(GetAttributeBytesLocked(session, ch, CkaLabel));

                    var matchedKey = keyEntries.FirstOrDefault(k => cid.Length > 0 && k.Id.AsSpan().SequenceEqual(cid));
                    if (matchedKey.Handle == 0 && clbl.Length > 0)
                        matchedKey = keyEntries.FirstOrDefault(k => k.Label.Equals(clbl, StringComparison.OrdinalIgnoreCase));
                    if (matchedKey.Handle == 0) continue;

                    string subject = "";
                    string thumb = "";
                    try
                    {
                        using var x2 = X509CertificateLoader.LoadCertificate(der);
                        subject = x2.Subject;
                        thumb = x2.Thumbprint;
                    }
                    catch { continue; }

                    result.Add(new Pkcs11TokenObject(
                        slotId, ch, matchedKey.Handle,
                        string.IsNullOrEmpty(clbl) ? matchedKey.Label : clbl,
                        Convert.ToHexString(cid),
                        matchedKey.KeyType,
                        subject, thumb, der));
                }
                return result;
            }
        }
        finally
        {
            CloseSession(session);
        }
    }

    public ulong OpenSession(ulong slotId, string? pin = null)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        lock (_gate)
        {
            ulong session;
            if (_isWindows)
            {
                var open = (delegate* unmanaged[Cdecl]<uint, uint, void*, void*, uint*, uint>)GetFn(FnOpenSession);
                uint h = 0;
                uint rv = open((uint)slotId, CkfSerialSession, null, null, &h);
                CheckRv("C_OpenSession", rv);
                session = h;
            }
            else
            {
                var open = (delegate* unmanaged[Cdecl]<nuint, nuint, void*, void*, nuint*, nuint>)GetFn(FnOpenSession);
                nuint h = 0;
                nuint rv = open((nuint)slotId, CkfSerialSession, null, null, &h);
                CheckRv("C_OpenSession", rv);
                session = h;
            }

            if (pin is not null)
            {
                byte[] pinBytes = Encoding.UTF8.GetBytes(pin);
                try
                {
                    ulong rv;
                    fixed (byte* pPin = pinBytes)
                    {
                        if (_isWindows)
                        {
                            var login = (delegate* unmanaged[Cdecl]<uint, uint, byte*, uint, uint>)GetFn(FnLogin);
                            rv = login((uint)session, CkuUser, pPin, (uint)pinBytes.Length);
                        }
                        else
                        {
                            var login = (delegate* unmanaged[Cdecl]<nuint, nuint, byte*, nuint, nuint>)GetFn(FnLogin);
                            rv = login((nuint)session, CkuUser, pPin, (nuint)pinBytes.Length);
                        }
                    }
                    if (rv != CkrOk && rv != CkrUserAlreadyLoggedIn)
                    {
                        CloseSessionLocked(session);
                        CheckRv("C_Login", rv);
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(pinBytes);
                }
            }
            return session;
        }
    }

    public void CloseSession(ulong sessionHandle)
    {
        if (Volatile.Read(ref _disposed) != 0 || sessionHandle == 0) return;
        lock (_gate) CloseSessionLocked(sessionHandle);
    }

    private void CloseSessionLocked(ulong sessionHandle)
    {
        if (_isWindows)
        {
            var close = (delegate* unmanaged[Cdecl]<uint, uint>)GetFn(FnCloseSession);
            _ = close((uint)sessionHandle);
        }
        else
        {
            var close = (delegate* unmanaged[Cdecl]<nuint, nuint>)GetFn(FnCloseSession);
            _ = close((nuint)sessionHandle);
        }
    }

    public byte[] Sign(ulong sessionHandle, ulong keyHandle, Pkcs11Mechanism mechanism, ReadOnlySpan<byte> data)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        lock (_gate)
        {
            byte[] dataCopy = data.ToArray();
            fixed (byte* pData = dataCopy)
            fixed (byte* pParam = mechanism.ParameterBytes)
            {
                if (_isWindows)
                {
                    CkMechanismWin mech = new()
                    {
                        Mechanism = mechanism.MechanismType,
                        Parameter = pParam,
                        ParameterLen = (uint)(mechanism.ParameterBytes?.Length ?? 0)
                    };
                    var signInit = (delegate* unmanaged[Cdecl]<uint, CkMechanismWin*, uint, uint>)GetFn(FnSignInit);
                    CheckRv("C_SignInit", signInit((uint)sessionHandle, &mech, (uint)keyHandle));

                    var cSign = (delegate* unmanaged[Cdecl]<uint, byte*, uint, byte*, uint*, uint>)GetFn(FnSign);
                    uint sigLen = 0;
                    CheckRv("C_Sign(len)", cSign((uint)sessionHandle, pData, (uint)dataCopy.Length, null, &sigLen));
                    if (sigLen == 0 || sigLen > 65_536)
                        throw new CryptographicException($"PKCS#11 C_Sign returned invalid signature length ({sigLen}).");
                    byte[] sig = new byte[sigLen];
                    fixed (byte* pSig = sig)
                        CheckRv("C_Sign", cSign((uint)sessionHandle, pData, (uint)dataCopy.Length, pSig, &sigLen));
                    return sigLen == sig.Length ? sig : sig[..(int)sigLen];
                }
                else
                {
                    CkMechanismUnix mech = new()
                    {
                        Mechanism = mechanism.MechanismType,
                        Parameter = pParam,
                        ParameterLen = (nuint)(mechanism.ParameterBytes?.Length ?? 0)
                    };
                    var signInit = (delegate* unmanaged[Cdecl]<nuint, CkMechanismUnix*, nuint, nuint>)GetFn(FnSignInit);
                    CheckRv("C_SignInit", signInit((nuint)sessionHandle, &mech, (nuint)keyHandle));

                    var cSign = (delegate* unmanaged[Cdecl]<nuint, byte*, nuint, byte*, nuint*, nuint>)GetFn(FnSign);
                    nuint sigLen = 0;
                    CheckRv("C_Sign(len)", cSign((nuint)sessionHandle, pData, (nuint)dataCopy.Length, null, &sigLen));
                    if (sigLen == 0 || sigLen > 65_536)
                        throw new CryptographicException($"PKCS#11 C_Sign returned invalid signature length ({sigLen}).");
                    byte[] sig = new byte[(int)sigLen];
                    fixed (byte* pSig = sig)
                        CheckRv("C_Sign", cSign((nuint)sessionHandle, pData, (nuint)dataCopy.Length, pSig, &sigLen));
                    return (int)sigLen == sig.Length ? sig : sig[..(int)sigLen];
                }
            }
        }
    }

    private Pkcs11SlotInfo ReadTokenInfoWin(uint slotId)
    {
        var fn = (delegate* unmanaged[Cdecl]<uint, CkTokenInfoWin*, uint>)GetFn(FnGetTokenInfo);
        CkTokenInfoWin info = default;
        uint rv = fn(slotId, &info);
        if (rv != CkrOk)
            return new Pkcs11SlotInfo(slotId, "(token unreadable)", "", "", "", false, false);
        return new Pkcs11SlotInfo(
            slotId,
            DecodeFixedAscii(info.Label, 32),
            DecodeFixedAscii(info.ManufacturerId, 32),
            DecodeFixedAscii(info.Model, 16),
            DecodeFixedAscii(info.SerialNumber, 16),
            (info.Flags & CkfLoginRequired) != 0,
            (info.Flags & CkfProtectedAuthPath) != 0);
    }

    private Pkcs11SlotInfo ReadTokenInfoUnix(nuint slotId)
    {
        var fn = (delegate* unmanaged[Cdecl]<nuint, CkTokenInfoUnix*, nuint>)GetFn(FnGetTokenInfo);
        CkTokenInfoUnix info = default;
        nuint rv = fn(slotId, &info);
        if (rv != CkrOk)
            return new Pkcs11SlotInfo(slotId, "(token unreadable)", "", "", "", false, false);
        return new Pkcs11SlotInfo(
            slotId,
            DecodeFixedAscii(info.Label, 32),
            DecodeFixedAscii(info.ManufacturerId, 32),
            DecodeFixedAscii(info.Model, 16),
            DecodeFixedAscii(info.SerialNumber, 16),
            (info.Flags & CkfLoginRequired) != 0,
            (info.Flags & CkfProtectedAuthPath) != 0);
    }

    private List<ulong> FindHandlesLocked(ulong session, uint objectClass)
    {
        var handles = new List<ulong>();
        if (_isWindows)
        {
            uint cls = objectClass;
            CkAttributeWin attr = new() { Type = CkaClass, Value = &cls, ValueLen = sizeof(uint) };
            var init = (delegate* unmanaged[Cdecl]<uint, CkAttributeWin*, uint, uint>)GetFn(FnFindObjectsInit);
            var find = (delegate* unmanaged[Cdecl]<uint, uint*, uint, uint*, uint>)GetFn(FnFindObjects);
            var fin = (delegate* unmanaged[Cdecl]<uint, uint>)GetFn(FnFindObjectsFinal);
            CheckRv("C_FindObjectsInit", init((uint)session, &attr, 1));
            try
            {
                uint* batch = stackalloc uint[32];
                while (handles.Count < 4096)
                {
                    uint found = 0;
                    CheckRv("C_FindObjects", find((uint)session, batch, 32, &found));
                    if (found == 0) break;
                    for (int i = 0; i < found; i++) handles.Add(batch[i]);
                }
            }
            finally { _ = fin((uint)session); }
        }
        else
        {
            nuint cls = objectClass;
            CkAttributeUnix attr = new() { Type = CkaClass, Value = &cls, ValueLen = (nuint)sizeof(nuint) };
            var init = (delegate* unmanaged[Cdecl]<nuint, CkAttributeUnix*, nuint, nuint>)GetFn(FnFindObjectsInit);
            var find = (delegate* unmanaged[Cdecl]<nuint, nuint*, nuint, nuint*, nuint>)GetFn(FnFindObjects);
            var fin = (delegate* unmanaged[Cdecl]<nuint, nuint>)GetFn(FnFindObjectsFinal);
            CheckRv("C_FindObjectsInit", init((nuint)session, &attr, 1));
            try
            {
                nuint* batch = stackalloc nuint[32];
                while (handles.Count < 4096)
                {
                    nuint found = 0;
                    CheckRv("C_FindObjects", find((nuint)session, batch, 32, &found));
                    if (found == 0) break;
                    for (int i = 0; i < (int)found; i++) handles.Add(batch[i]);
                }
            }
            finally { _ = fin((nuint)session); }
        }
        return handles;
    }

    private byte[]? GetAttributeBytesLocked(ulong session, ulong objHandle, uint attrType)
    {
        const int MaxAttrBytes = 1024 * 1024;
        if (_isWindows)
        {
            var getAttr = (delegate* unmanaged[Cdecl]<uint, uint, CkAttributeWin*, uint, uint>)GetFn(FnGetAttributeValue);
            CkAttributeWin attr = new() { Type = attrType, Value = null, ValueLen = 0 };
            if (getAttr((uint)session, (uint)objHandle, &attr, 1) != CkrOk || attr.ValueLen == 0 || attr.ValueLen == unchecked((uint)-1) || attr.ValueLen > MaxAttrBytes)
                return null;
            byte[] buf = new byte[attr.ValueLen];
            fixed (byte* p = buf)
            {
                attr.Value = p;
                if (getAttr((uint)session, (uint)objHandle, &attr, 1) != CkrOk)
                    return null;
            }
            return buf;
        }
        else
        {
            var getAttr = (delegate* unmanaged[Cdecl]<nuint, nuint, CkAttributeUnix*, nuint, nuint>)GetFn(FnGetAttributeValue);
            CkAttributeUnix attr = new() { Type = attrType, Value = null, ValueLen = 0 };
            if (getAttr((nuint)session, (nuint)objHandle, &attr, 1) != CkrOk || attr.ValueLen == 0 || attr.ValueLen == unchecked((nuint)(-1)) || attr.ValueLen > (nuint)MaxAttrBytes)
                return null;
            byte[] buf = new byte[(int)attr.ValueLen];
            fixed (byte* p = buf)
            {
                attr.Value = p;
                if (getAttr((nuint)session, (nuint)objHandle, &attr, 1) != CkrOk)
                    return null;
            }
            return buf;
        }
    }

    private uint ReadUlongAttrLocked(ulong session, ulong objHandle, uint attrType)
    {
        byte[]? b = GetAttributeBytesLocked(session, objHandle, attrType);
        if (b is null) return uint.MaxValue;
        if (b.Length == 4) return BitConverter.ToUInt32(b, 0);
        if (b.Length == 8) return (uint)BitConverter.ToUInt64(b, 0);
        return uint.MaxValue;
    }

    private static string DecodeFixedAscii(byte* ptr, int len) =>
        Encoding.UTF8.GetString(new ReadOnlySpan<byte>(ptr, len)).TrimEnd(' ', '\0');

    private static string DecodeUtf8Trim(byte[]? data) =>
        data is null || data.Length == 0 ? "" : Encoding.UTF8.GetString(data).TrimEnd('\0', ' ');

    private static void CheckRv(string op, ulong rv)
    {
        if (rv != CkrOk)
            throw new CryptographicException($"PKCS#11 {op} failed (CKR 0x{rv:X8}).");
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        lock (_gate)
        {
            if (_weInitialized)
            {
                try
                {
                    if (_isWindows)
                    {
                        var fin = (delegate* unmanaged[Cdecl]<void*, uint>)GetFn(FnFinalize);
                        _ = fin(null);
                    }
                    else
                    {
                        var fin = (delegate* unmanaged[Cdecl]<void*, nuint>)GetFn(FnFinalize);
                        _ = fin(null);
                    }
                }
                catch { }
            }
            NativeLibrary.Free(_libHandle);
        }
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    private struct CkInitializeArgsWin
    {
        public IntPtr CreateMutex;
        public IntPtr DestroyMutex;
        public IntPtr LockMutex;
        public IntPtr UnlockMutex;
        public uint Flags;
        public IntPtr Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CkInitializeArgsUnix
    {
        public IntPtr CreateMutex;
        public IntPtr DestroyMutex;
        public IntPtr LockMutex;
        public IntPtr UnlockMutex;
        public nuint Flags;
        public IntPtr Reserved;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    private struct CkAttributeWin
    {
        public uint Type;
        public void* Value;
        public uint ValueLen;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CkAttributeUnix
    {
        public nuint Type;
        public void* Value;
        public nuint ValueLen;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    private struct CkMechanismWin
    {
        public uint Mechanism;
        public void* Parameter;
        public uint ParameterLen;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CkMechanismUnix
    {
        public nuint Mechanism;
        public void* Parameter;
        public nuint ParameterLen;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    private struct CkTokenInfoWin
    {
        public fixed byte Label[32];
        public fixed byte ManufacturerId[32];
        public fixed byte Model[16];
        public fixed byte SerialNumber[16];
        public uint Flags;
        public uint MaxSessionCount;
        public uint SessionCount;
        public uint MaxRwSessionCount;
        public uint RwSessionCount;
        public uint MaxPinLen;
        public uint MinPinLen;
        public uint TotalPublicMemory;
        public uint FreePublicMemory;
        public uint TotalPrivateMemory;
        public uint FreePrivateMemory;
        public byte HardwareMajor;
        public byte HardwareMinor;
        public byte FirmwareMajor;
        public byte FirmwareMinor;
        public fixed byte UtcTime[16];
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CkTokenInfoUnix
    {
        public fixed byte Label[32];
        public fixed byte ManufacturerId[32];
        public fixed byte Model[16];
        public fixed byte SerialNumber[16];
        public nuint Flags;
        public nuint MaxSessionCount;
        public nuint SessionCount;
        public nuint MaxRwSessionCount;
        public nuint RwSessionCount;
        public nuint MaxPinLen;
        public nuint MinPinLen;
        public nuint TotalPublicMemory;
        public nuint FreePublicMemory;
        public nuint TotalPrivateMemory;
        public nuint FreePrivateMemory;
        public byte HardwareMajor;
        public byte HardwareMinor;
        public byte FirmwareMajor;
        public byte FirmwareMinor;
        public fixed byte UtcTime[16];
    }
}
