using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;

namespace ApiTester.Core;

/// <summary>Notices that a caller has gone while nothing is being written to it. A relay waiting for
/// a site's next byte learns that its caller left only when that byte arrives and cannot be passed
/// on, and a quiet event stream may never send one: each abandoned page would keep one of the site's
/// connections until none is left. The answer is in the machine's own TCP table, which knows the
/// connection behind every request, whichever listener accepted it.
/// <para>The table is read only while a request has been quiet for a whole interval, and once for all
/// of them. Ordinary traffic pays for it only until the address it arrives on has been found there.</para></summary>
internal sealed class CallerWatch : IDisposable
{
    internal readonly record struct Connection(IPEndPoint Local, IPEndPoint Remote, TcpState State);

    private static readonly TimeSpan DefaultInterval = TimeSpan.FromSeconds(1);

    private readonly TimeSpan _interval;
    private readonly Func<IEnumerable<Connection>> _table;
    private readonly ConcurrentDictionary<Caller, byte> _callers = new();
    private readonly Timer _timer;
    private int _armed;
    // Addresses under which a request's connection has been found in the table. Only there does a
    // connection's absence mean that it was reset; anywhere else the two may not be comparable.
    private readonly ConcurrentDictionary<IPAddress, byte> _comparable = new();
    // When an address was last looked for outside the regular looks, so that one the table never has
    // costs a read for each interval and not for each request.
    private long _lookedFor = long.MinValue;

    public CallerWatch(TimeSpan? interval = null, Func<IEnumerable<Connection>>? table = null)
    {
        _interval = interval ?? DefaultInterval;
        _table = table ?? MachineTable;
        // Windows lists every loopback connection. Not left to be learnt: what came first may have been too
        // short to be seen there, and a caller that then leaves a quiet stream would go unnoticed.
        if (table is null && OperatingSystem.IsWindows())
            _comparable[IPAddress.Loopback] = _comparable[IPAddress.IPv6Loopback] = 0;
        _timer = new Timer(_ => Tick(), null, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
    }

    /// <summary>Watch the connection a request arrived on until the result is disposed.</summary>
    public Caller Watch(EndPoint? local, EndPoint? remote, CancellationToken ct)
    {
        var caller = new Caller(this, local as IPEndPoint, remote as IPEndPoint, ct);
        if (caller.Local is not null && caller.Remote is not null)
        {
            _callers[caller] = 0;
            // At once, while the caller is surely there: one that resets its connection before the first
            // look would leave nothing to learn from.
            if (!_comparable.ContainsKey(caller.Local.Address) && LookForAddress())
                ThreadPool.QueueUserWorkItem(_ => Try(Learn));
            Arm();
        }
        return caller;
    }

    private bool LookForAddress()
    {
        long now = Environment.TickCount64, last = Volatile.Read(ref _lookedFor);
        return (last == long.MinValue || now - last >= _interval.TotalMilliseconds) &&
               Interlocked.CompareExchange(ref _lookedFor, now, last) == last;
    }

    private void Arm()
    {
        if (Interlocked.Exchange(ref _armed, 1) != 0) return;
        try { _timer.Change(_interval, Timeout.InfiniteTimeSpan); }
        catch (ObjectDisposedException) { }
    }

    private void Tick()
    {
        Try(Look);
        Volatile.Write(ref _armed, 0);
        if (!_callers.IsEmpty) Arm();
    }

    private static void Try(Action look)
    {
        try { look(); }
        catch (Exception ex) when (ex is NetworkInformationException or PlatformNotSupportedException or IOException or UnauthorizedAccessException)
        { /* no table this time: a caller that left is noticed at the next look, or by a failed write */ }
    }

    private void Look()
    {
        var quiet = new List<Caller>();
        foreach (var caller in _callers.Keys)
            if (caller.QuietSinceLastLook()) quiet.Add(caller);
        var asked = Unknown();
        asked.AddRange(quiet);
        if (asked.Count == 0) return;

        var states = StatesOf(asked);
        foreach (var caller in quiet)
        {
            bool gone = states.TryGetValue((caller.Local!, caller.Remote!), out var state)
                // Its end is closed: a caller waiting for more would have kept it open.
                ? state is not (TcpState.Established or TcpState.SynReceived)
                : _comparable.ContainsKey(caller.Local!.Address);
            if (gone) caller.Leave();
        }
    }

    private void Learn()
    {
        if (Unknown() is { Count: > 0 } asked) StatesOf(asked);
    }

    /// <summary>The callers on an address that has not been found in the table yet.</summary>
    private List<Caller> Unknown()
    {
        var unknown = new List<Caller>();
        foreach (var caller in _callers.Keys)
            if (!_comparable.ContainsKey(caller.Local!.Address)) unknown.Add(caller);
        return unknown;
    }

    /// <summary>Reads the table, and keeps the addresses these callers are found under.</summary>
    private Dictionary<(IPEndPoint, IPEndPoint), TcpState> StatesOf(List<Caller> callers)
    {
        var ports = callers.Select(c => c.Local!.Port).ToHashSet();
        var states = new Dictionary<(IPEndPoint, IPEndPoint), TcpState>();
        foreach (var c in _table())
            if (ports.Contains(c.Local.Port)) states[(Plain(c.Local)!, Plain(c.Remote)!)] = c.State;

        foreach (var caller in callers)
            if (states.TryGetValue((caller.Local!, caller.Remote!), out var state) &&
                state is TcpState.Established or TcpState.SynReceived)
                _comparable.TryAdd(caller.Local!.Address, 0);
        return states;
    }

    private static IEnumerable<Connection> MachineTable()
    {
        foreach (var c in IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections())
            yield return new Connection(c.LocalEndPoint, c.RemoteEndPoint, c.State);
    }

    /// <summary>One spelling per address: an IPv4 caller of a dual-stack socket, and an IPv6 address
    /// with its zone, are written differently by a listener and by the table.</summary>
    private static IPEndPoint? Plain(IPEndPoint? end)
    {
        if (end is null) return null;
        var address = end.Address.IsIPv4MappedToIPv6 ? end.Address.MapToIPv4()
            : end.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? new IPAddress(end.Address.GetAddressBytes())
            : end.Address;
        return new IPEndPoint(address, end.Port);
    }

    public void Dispose() => _timer.Dispose();

    /// <summary>One request's caller. <see cref="Token"/> is cancelled when it leaves, and with the
    /// token the request itself runs under.</summary>
    internal sealed class Caller : IDisposable
    {
        private readonly CallerWatch _watch;
        private readonly CancellationTokenSource _gone;
        // One look has to pass without anything relayed before the table is asked.
        private int _quietLooks;
        private volatile bool _left;

        internal Caller(CallerWatch watch, IPEndPoint? local, IPEndPoint? remote, CancellationToken ct)
        {
            _watch = watch;
            Local = Plain(local);
            Remote = Plain(remote);
            _gone = CancellationTokenSource.CreateLinkedTokenSource(ct);
            Token = _gone.Token;
        }

        internal IPEndPoint? Local { get; }
        internal IPEndPoint? Remote { get; }
        public CancellationToken Token { get; }

        /// <summary>The caller closed its connection.</summary>
        public bool Left => _left;

        /// <summary>Something was passed on to the caller, so it is there.</summary>
        public void Reached() => Volatile.Write(ref _quietLooks, 0);

        internal bool QuietSinceLastLook() => Interlocked.Increment(ref _quietLooks) > 1;

        internal void Leave()
        {
            _left = true;
            try { _gone.Cancel(); } catch (ObjectDisposedException) { /* the request has just ended */ }
        }

        public void Dispose()
        {
            _watch._callers.TryRemove(this, out _);
            _gone.Dispose();
        }
    }
}
