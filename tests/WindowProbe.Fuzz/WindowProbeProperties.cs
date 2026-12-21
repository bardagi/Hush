using System;
using System.Globalization;
using System.Linq;
using FsCheck;
using FsCheck.Fluent;
using Hush.WindowProbe;

internal static class WindowProbeProperties
{
    private static bool RoundTrip(PositiveInt[] values)
    {
        var ids = values.Select(v => v.Get).ToArray();
        var lines = ids.Select(id => id.ToString(CultureInfo.InvariantCulture));
        return Program.TryParseProcessIds(lines, out var result)
            && result.SequenceEqual(ids.Distinct().OrderBy(id => id));
    }

    private static bool CheckRecord(string record)
    {
        // Independently specify the wire format and check that a bad line
        // between two valid ones cannot yield a partial set of visible PIDs.
        bool valid = !string.IsNullOrEmpty(record) && record[0] != '0'
            && record.All(c => c >= '0' && c <= '9')
            && (record.Length < 10 ||
                (record.Length == 10 && string.CompareOrdinal(record, "2147483647") <= 0));
        bool accepted = Program.TryParseProcessIds(new[] { "7", record, "3" }, out var result);
        if (!valid)
            return !accepted && result == null;

        int id = int.Parse(record, CultureInfo.InvariantCulture);
        return accepted && result.SequenceEqual(new[] { 7, id, 3 }.Distinct().OrderBy(i => i));
    }

    public static void Main()
    {
        foreach (var record in new[] { null, "", "0", "-1", "01", "+1", "1\0", " 1", "2147483647", "2147483648" })
            if (!CheckRecord(record))
                throw new InvalidOperationException("Unexpected PID boundary result for: " + record);

        var config = Config.QuickThrowOnFailure.WithMaxTest(1000);
        Check.One(nameof(RoundTrip), config, Prop.ForAll<PositiveInt[]>(RoundTrip));
        Check.One(nameof(CheckRecord), config, Prop.ForAll<string>(CheckRecord));
    }
}
