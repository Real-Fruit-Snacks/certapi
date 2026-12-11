using System.Numerics;

namespace ApiTester.Core;

/// <summary>One linear latency histogram bucket exported from <see cref="HdrHistogram"/> for
/// Studio percentile charts and machine-readable benchmark telemetry.</summary>
public sealed record HdrHistogramBucket(double LowerMs, double UpperMs, long Count);

/// <summary>Fixed-memory logarithmic latency histogram (HDR-style) storing sub-millisecond
/// timings in microseconds from 1 µs up to ~268.4 seconds (or clamped above) with ~3 significant
/// digits of precision in ~152 KB regardless of sample count.</summary>
public sealed class HdrHistogram
{
    private const int SubBucketHalfCountMagnitude = 10;              // 1024 half-buckets → ~0.1% relative precision
    private const int SubBucketHalfCount = 1 << SubBucketHalfCountMagnitude;
    private const int SubBucketCount = SubBucketHalfCount * 2;       // 2048
    private const int SubBucketMask = SubBucketCount - 1;
    private const int BucketCount = 18;                              // covers up to ~2^28 µs (~268 seconds)
    private const long MaxTrackableMicros = (1L << (BucketCount + SubBucketHalfCountMagnitude)) - 1;

    private readonly long[] _counts = new long[(BucketCount + 1) * SubBucketHalfCount];
    private long _totalCount;
    private long _minMicros = long.MaxValue;
    private long _maxMicros;

    public long TotalCount => _totalCount;
    public double MinMs => _totalCount == 0 ? 0 : _minMicros / 1000.0;
    public double MaxMs => _totalCount == 0 ? 0 : _maxMicros / 1000.0;

    /// <summary>Record a single elapsed latency in milliseconds.</summary>
    public void RecordMs(double ms)
    {
        if (double.IsNaN(ms) || double.IsInfinity(ms) || ms < 0) return;
        double scaled = ms * 1000.0;
        long micros = scaled >= MaxTrackableMicros ? MaxTrackableMicros : (long)Math.Round(scaled);
        int idx = IndexOf(micros);
        _counts[idx]++;
        _totalCount++;
        if (micros < _minMicros) _minMicros = micros;
        if (micros > _maxMicros) _maxMicros = micros;
    }

    /// <summary>Merge another histogram (e.g. from a worker thread) into this one.</summary>
    public void Merge(HdrHistogram other)
    {
        if (other._totalCount == 0) return;
        for (int i = 0; i < _counts.Length; i++)
            _counts[i] += other._counts[i];
        _totalCount += other._totalCount;
        if (other._minMicros < _minMicros) _minMicros = other._minMicros;
        if (other._maxMicros > _maxMicros) _maxMicros = other._maxMicros;
    }

    /// <summary>Nearest-rank percentile in milliseconds (0–100).</summary>
    public double PercentileMs(double percentile)
    {
        if (_totalCount == 0) return 0;
        if (percentile <= 0) return MinMs;
        if (percentile >= 100) return MaxMs;
        long target = (long)Math.Ceiling(percentile / 100.0 * _totalCount);
        if (target < 1) target = 1;
        long running = 0;
        for (int i = 0; i < _counts.Length; i++)
        {
            long c = _counts[i];
            if (c == 0) continue;
            running += c;
            if (running >= target)
            {
                // Report the highest equivalent value in the bucket (standard HDR conservative
                // bound) so threshold gates (e.g. p99 < 250ms) never pass due to downward bucketing.
                long v = HighestEquivalentValue(i);
                if (v < _minMicros) v = _minMicros;
                if (v > _maxMicros) v = _maxMicros;
                return v / 1000.0;
            }
        }
        return MaxMs;
    }

    /// <summary>Exports linear-bucket latency distribution directly from the HDR counts for visual charts.</summary>
    public List<HdrHistogramBucket> ToLinearBuckets(int buckets = 12)
    {
        var result = new List<HdrHistogramBucket>();
        if (_totalCount == 0) return result;
        double min = MinMs, max = MaxMs;
        buckets = Math.Clamp(buckets, 1, 24);
        var binCounts = new long[buckets];
        double span = max - min;
        if (span <= 0)
        {
            binCounts[0] = _totalCount;
        }
        else
        {
            for (int i = 0; i < _counts.Length; i++)
            {
                long c = _counts[i];
                if (c == 0) continue;
                double v = Math.Clamp(ValueFromIndex(i) / 1000.0, min, max);
                int idx = (int)Math.Floor((v - min) / span * buckets);
                if (idx >= buckets) idx = buckets - 1;
                binCounts[idx] += c;
            }
        }
        double step = span <= 0 ? 0 : span / buckets;
        for (int i = 0; i < buckets; i++)
        {
            double lo = min + i * step;
            double hi = i == buckets - 1 ? max : min + (i + 1) * step;
            result.Add(new HdrHistogramBucket(Math.Round(lo, 3), Math.Round(hi, 3), binCounts[i]));
        }
        return result;
    }

    /// <summary>Format a compact linear-bucket ASCII histogram directly from the HDR counts
    /// without needing per-sample retention.</summary>
    public string FormatAscii(int buckets = 10, int barWidth = 30)
    {
        if (_totalCount == 0) return "";
        double min = MinMs, max = MaxMs;
        buckets = Math.Clamp(buckets, 1, 20);
        var binCounts = new long[buckets];
        double span = max - min;
        if (span <= 0)
        {
            binCounts[0] = _totalCount;
        }
        else
        {
            for (int i = 0; i < _counts.Length; i++)
            {
                long c = _counts[i];
                if (c == 0) continue;
                double v = Math.Clamp(ValueFromIndex(i) / 1000.0, min, max);
                int idx = (int)Math.Floor((v - min) / span * buckets);
                if (idx >= buckets) idx = buckets - 1;
                binCounts[idx] += c;
            }
        }
        long peak = 0;
        foreach (var c in binCounts) if (c > peak) peak = c;
        barWidth = Math.Clamp(barWidth, 1, 120);
        var sb = new System.Text.StringBuilder();
        double step = span <= 0 ? 0 : span / buckets;
        for (int i = 0; i < buckets; i++)
        {
            double lo = min + i * step;
            double hi = i == buckets - 1 ? max : min + (i + 1) * step;
            int width = peak == 0 ? 0 : (int)Math.Round((double)binCounts[i] / peak * barWidth);
            sb.AppendFormat(System.Globalization.CultureInfo.InvariantCulture,
                "  {0,7:F1} - {1,7:F1} ms | {2} ({3})\n",
                lo, hi, new string('#', width).PadRight(barWidth), binCounts[i]);
        }
        return sb.ToString().TrimEnd();
    }

    private static int IndexOf(long value)
    {
        int bucketIndex = BucketIndex(value);
        int subBucketIndex = (int)(value >> bucketIndex);
        int index = ((bucketIndex + 1) << SubBucketHalfCountMagnitude) + subBucketIndex - SubBucketHalfCount;
        return Math.Clamp(index, 0, (BucketCount + 1) * SubBucketHalfCount - 1);
    }

    private static int BucketIndex(long value)
    {
        int leading = BitOperations.LeadingZeroCount((ulong)(value | SubBucketMask));
        int pow2Ceiling = 64 - leading;
        int bucket = pow2Ceiling - (SubBucketHalfCountMagnitude + 1);
        return bucket < 0 ? 0 : bucket;
    }

    private static long HighestEquivalentValue(int index)
    {
        int bucketIndex = (index >> SubBucketHalfCountMagnitude) - 1;
        if (bucketIndex <= 0) return ValueFromIndex(index);
        long lo = ValueFromIndex(index);
        long unit = 1L << bucketIndex;
        return Math.Min(MaxTrackableMicros, lo + unit - 1);
    }

    private static long ValueFromIndex(int index)
    {
        int bucketIndex = (index >> SubBucketHalfCountMagnitude) - 1;
        int subBucketIndex = (index & (SubBucketHalfCount - 1)) + SubBucketHalfCount;
        if (bucketIndex < 0)
        {
            subBucketIndex -= SubBucketHalfCount;
            bucketIndex = 0;
        }
        return (long)subBucketIndex << bucketIndex;
    }
}
