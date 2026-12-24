namespace ApiTester;

/// <summary>The LINQ operators certapi uses, written as plain loops. System.Linq builds a set of
/// specialised iterator classes for every element type, and for the more than a thousand calls in
/// this code that was about 0.8 MB of the released exe. The compiler picks these without a change
/// at the call, because it looks in the enclosing namespace before the imported ones; an operator
/// missing here comes from System.Linq as before. Same results and the same laziness, except that a
/// null argument may be reported when the sequence is read rather than when it is made.</summary>
internal static class Seq
{
    public static IEnumerable<R> Select<T, R>(this IEnumerable<T> source, Func<T, R> selector)
    {
        ArgumentNullException.ThrowIfNull(source);
        return Run(source, selector);
        static IEnumerable<R> Run(IEnumerable<T> source, Func<T, R> selector) { foreach (var x in source) yield return selector(x); }
    }

    public static IEnumerable<R> Select<T, R>(this IEnumerable<T> source, Func<T, int, R> selector)
    {
        ArgumentNullException.ThrowIfNull(source);
        return Run(source, selector);
        static IEnumerable<R> Run(IEnumerable<T> source, Func<T, int, R> selector) { int i = 0; foreach (var x in source) yield return selector(x, i++); }
    }

    public static IEnumerable<R> SelectMany<T, R>(this IEnumerable<T> source, Func<T, IEnumerable<R>> selector)
    {
        foreach (var x in source) foreach (var y in selector(x)) yield return y;
    }

    public static IEnumerable<T> Where<T>(this IEnumerable<T> source, Func<T, bool> predicate)
    {
        ArgumentNullException.ThrowIfNull(source);
        return Run(source, predicate);
        static IEnumerable<T> Run(IEnumerable<T> source, Func<T, bool> predicate) { foreach (var x in source) if (predicate(x)) yield return x; }
    }

    public static IEnumerable<T> Cast<T>(this System.Collections.IEnumerable source)
    {
        if (source is IEnumerable<T> typed) return typed;
        return Run(source);
        static IEnumerable<T> Run(System.Collections.IEnumerable source) { foreach (object? x in source) yield return (T)x!; }
    }

    public static IEnumerable<T> OfType<T>(this System.Collections.IEnumerable source)
    {
        foreach (object? x in source) if (x is T t) yield return t;
    }

    public static IEnumerable<T> Concat<T>(this IEnumerable<T> first, IEnumerable<T> second)
    {
        foreach (var x in first) yield return x;
        foreach (var x in second) yield return x;
    }

    public static IEnumerable<T> Append<T>(this IEnumerable<T> source, T item) { foreach (var x in source) yield return x; yield return item; }

    public static IEnumerable<T> Prepend<T>(this IEnumerable<T> source, T item) { yield return item; foreach (var x in source) yield return x; }

    public static IEnumerable<T> Skip<T>(this IEnumerable<T> source, int count) { foreach (var x in source) { if (count > 0) count--; else yield return x; } }

    public static IEnumerable<T> Take<T>(this IEnumerable<T> source, int count)
    {
        if (count <= 0) yield break;
        foreach (var x in source) { yield return x; if (--count == 0) yield break; }
    }

    public static IEnumerable<T> Distinct<T>(this IEnumerable<T> source, IEqualityComparer<T>? comparer = null)
    {
        var seen = new HashSet<T>(comparer);
        foreach (var x in source) if (seen.Add(x)) yield return x;
    }

    public static IEnumerable<(T First, U Second)> Zip<T, U>(this IEnumerable<T> first, IEnumerable<U> second)
    {
        using var b = second.GetEnumerator();
        foreach (var x in first) { if (!b.MoveNext()) yield break; yield return (x, b.Current); }
    }

    public static IEnumerable<Group<K, T>> GroupBy<T, K>(this IEnumerable<T> source, Func<T, K> key, IEqualityComparer<K>? comparer = null) where K : notnull
    {
        var groups = new List<Group<K, T>>();
        var byKey = new Dictionary<K, Group<K, T>>(comparer);
        foreach (var x in source)
        {
            K k = key(x);
            if (!byKey.TryGetValue(k, out var group)) { byKey.Add(k, group = new(k)); groups.Add(group); }
            group.Add(x);
        }
        foreach (var group in groups) yield return group;
    }

    public static Ordered<T> OrderBy<T, K>(this IEnumerable<T> source, Func<T, K> key, IComparer<K>? comparer = null) => new(source, By(key, comparer, false));
    public static Ordered<T> OrderByDescending<T, K>(this IEnumerable<T> source, Func<T, K> key, IComparer<K>? comparer = null) => new(source, By(key, comparer, true));
    public static Ordered<T> ThenBy<T, K>(this Ordered<T> source, Func<T, K> key, IComparer<K>? comparer = null) => source.Then(By(key, comparer, false));
    public static Ordered<T> ThenByDescending<T, K>(this Ordered<T> source, Func<T, K> key, IComparer<K>? comparer = null) => source.Then(By(key, comparer, true));
    public static Ordered<T> Order<T>(this IEnumerable<T> source, IComparer<T>? comparer = null) => new(source, By<T, T>(x => x, comparer, false));

    /// <summary>One sort level: reads every item's key once, then compares items by their index.</summary>
    private static Func<List<T>, Comparison<int>> By<T, K>(Func<T, K> key, IComparer<K>? comparer, bool descending) => items =>
    {
        var keys = new K[items.Count];
        for (int i = 0; i < keys.Length; i++) keys[i] = key(items[i]);
        var c = comparer ?? Comparer<K>.Default;
        return descending ? (a, b) => c.Compare(keys[b], keys[a]) : (a, b) => c.Compare(keys[a], keys[b]);
    };

    public static List<T> ToList<T>(this IEnumerable<T> source) => new(source);
    public static T[] ToArray<T>(this IEnumerable<T> source) => new List<T>(source).ToArray();
    public static HashSet<T> ToHashSet<T>(this IEnumerable<T> source, IEqualityComparer<T>? comparer = null) => new(source, comparer);

    public static Dictionary<K, T> ToDictionary<T, K>(this IEnumerable<T> source, Func<T, K> key, IEqualityComparer<K>? comparer = null) where K : notnull
    {
        var map = new Dictionary<K, T>(comparer);
        foreach (var x in source) map.Add(key(x), x);
        return map;
    }

    public static Dictionary<K, V> ToDictionary<T, K, V>(this IEnumerable<T> source, Func<T, K> key, Func<T, V> value, IEqualityComparer<K>? comparer = null) where K : notnull
    {
        var map = new Dictionary<K, V>(comparer);
        foreach (var x in source) map.Add(key(x), value(x));
        return map;
    }

    public static bool Any<T>(this IEnumerable<T> source)
    {
        if (source is ICollection<T> c) return c.Count > 0;
        foreach (var _ in source) return true;
        return false;
    }

    public static bool Any<T>(this IEnumerable<T> source, Func<T, bool> predicate) { foreach (var x in source) if (predicate(x)) return true; return false; }
    public static bool All<T>(this IEnumerable<T> source, Func<T, bool> predicate) { foreach (var x in source) if (!predicate(x)) return false; return true; }

    public static bool Contains<T>(this IEnumerable<T> source, T value, IEqualityComparer<T>? comparer = null)
    {
        if (comparer is null && source is ICollection<T> c) return c.Contains(value);
        comparer ??= EqualityComparer<T>.Default;
        foreach (var x in source) if (comparer.Equals(x, value)) return true;
        return false;
    }

    public static bool SequenceEqual<T>(this IEnumerable<T> first, IEnumerable<T> second)
    {
        using var b = second.GetEnumerator();
        foreach (var x in first) if (!b.MoveNext() || !EqualityComparer<T>.Default.Equals(x, b.Current)) return false;
        return !b.MoveNext();
    }

    public static T First<T>(this IEnumerable<T> source) { foreach (var x in source) return x; throw NoElements(); }
    public static T First<T>(this IEnumerable<T> source, Func<T, bool> predicate) { foreach (var x in source) if (predicate(x)) return x; throw NoMatch(); }
    public static T? FirstOrDefault<T>(this IEnumerable<T> source) { foreach (var x in source) return x; return default; }
    public static T FirstOrDefault<T>(this IEnumerable<T> source, T otherwise) { foreach (var x in source) return x; return otherwise; }
    public static T? FirstOrDefault<T>(this IEnumerable<T> source, Func<T, bool> predicate) { foreach (var x in source) if (predicate(x)) return x; return default; }
    public static T FirstOrDefault<T>(this IEnumerable<T> source, Func<T, bool> predicate, T otherwise) { foreach (var x in source) if (predicate(x)) return x; return otherwise; }

    public static T Last<T>(this IEnumerable<T> source, Func<T, bool> predicate)
    {
        bool found = false; T? last = default;
        foreach (var x in source) if (predicate(x)) { last = x; found = true; }
        return found ? last! : throw NoMatch();
    }

    public static T? LastOrDefault<T>(this IEnumerable<T> source)
    {
        if (source is IList<T> list) return list.Count > 0 ? list[^1] : default;
        T? last = default;
        foreach (var x in source) last = x;
        return last;
    }

    public static T? LastOrDefault<T>(this IEnumerable<T> source, Func<T, bool> predicate) { T? last = default; foreach (var x in source) if (predicate(x)) last = x; return last; }

    public static int Count<T>(this IEnumerable<T> source)
    {
        if (source is ICollection<T> c) return c.Count;
        int n = 0;
        foreach (var _ in source) n++;
        return n;
    }

    public static int Count<T>(this IEnumerable<T> source, Func<T, bool> predicate) { int n = 0; foreach (var x in source) if (predicate(x)) n++; return n; }

    public static int Sum<T>(this IEnumerable<T> source, Func<T, int> selector) { int sum = 0; foreach (var x in source) sum = checked(sum + selector(x)); return sum; }
    public static long Sum<T>(this IEnumerable<T> source, Func<T, long> selector) { long sum = 0; foreach (var x in source) sum = checked(sum + selector(x)); return sum; }
    public static double Sum<T>(this IEnumerable<T> source, Func<T, double> selector) { double sum = 0; foreach (var x in source) sum += selector(x); return sum; }

    public static int Max(this IEnumerable<int> source) => source.Max(x => x);

    public static K Max<T, K>(this IEnumerable<T> source, Func<T, K> selector) where K : struct
    {
        using var e = source.GetEnumerator();
        if (!e.MoveNext()) throw NoElements();
        K max = selector(e.Current);
        while (e.MoveNext()) { K k = selector(e.Current); if (Comparer<K>.Default.Compare(k, max) > 0) max = k; }
        return max;
    }

    private static InvalidOperationException NoElements() => new("Sequence contains no elements");
    private static InvalidOperationException NoMatch() => new("Sequence contains no matching element");
}

/// <summary>One group of <see cref="Seq.GroupBy"/>, its items in the order they came.</summary>
internal sealed class Group<K, T>(K key) : List<T>
{
    public K Key => key;
}

/// <summary>A sequence sorted when it is read. Stable, as LINQ's OrderBy is.</summary>
internal sealed class Ordered<T>(IEnumerable<T> source, Func<List<T>, Comparison<int>> level) : IEnumerable<T>
{
    internal Ordered<T> Then(Func<List<T>, Comparison<int>> next) => new(source, items =>
    {
        var a = level(items);
        var b = next(items);
        return (x, y) => a(x, y) is var r and not 0 ? r : b(x, y);
    });

    public IEnumerator<T> GetEnumerator()
    {
        var items = new List<T>(source);
        var order = new int[items.Count];
        for (int i = 0; i < order.Length; i++) order[i] = i;
        var compare = level(items);
        Array.Sort(order, (x, y) => compare(x, y) is var r and not 0 ? r : x - y);
        foreach (int i in order) yield return items[i];
    }

    System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
}
