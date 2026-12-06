using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;
using LicenseKitSdk;

namespace HostExample;

internal static class Program
{
    private const string Product = "com.digitavision.example";
    private const string Kid = "test-1";
    private const string PublicKey = "6kpsY-KcUgq-9VB7Ey7F-ZVHdq6-vnuSQh7qaRRG0iw";

    private static readonly TrustedKey[] Pins = { new(Kid, PublicKey) };

    private static void ConfigureNative()
    {
        var overridePath = Environment.GetEnvironmentVariable("LK_NATIVE_LIBRARY");
        NativeLibrary.SetDllImportResolver(typeof(LicenseKit).Assembly, (name, _, _) =>
        {
            if (name != "licensekit") return IntPtr.Zero;
            var candidate = !string.IsNullOrEmpty(overridePath)
                ? overridePath
                : Path.Combine(
                    AppContext.BaseDirectory,
                    OperatingSystem.IsWindows() ? "licensekit.dll"
                        : OperatingSystem.IsMacOS() ? "liblicensekit.dylib"
                        : "liblicensekit.so");
            return File.Exists(candidate) ? NativeLibrary.Load(candidate) : IntPtr.Zero;
        });
    }

    private static int Main(string[] args)
    {
        ConfigureNative();
        return args switch
        {
            ["verify", ..] => Verify(args[1..]),
            ["selftest", ..] => SelfTest(),
            _ => Usage(),
        };
    }

    private static int Verify(string[] args)
    {
        string? license = null, feature = null, device = null;
        long? lastSeen = null;
        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--license" when ++i < args.Length: license = args[i]; break;
                case "--feature" when ++i < args.Length: feature = args[i]; break;
                case "--device" when ++i < args.Length: device = args[i]; break;
                case "--last-seen" when ++i < args.Length && long.TryParse(args[i], out var seen):
                    lastSeen = seen;
                    break;
                default: return Usage();
            }
        }
        if (license is null) return Usage();
        string token;
        try
        {
            token = File.ReadAllText(license).Trim();
        }
        catch (Exception error)
        {
            Console.Error.WriteLine($"error: {error.Message}");
            return 2;
        }
        var status = LicenseKit.Check(token, Pins, Product, device, feature, lastSeen);
        Console.WriteLine(status);
        return status == Status.Valid ? 0 : 1;
    }

    private static int SelfTest()
    {
        var issuer = Environment.GetEnvironmentVariable("LK_ISSUER") ?? FindIssuer();
        if (issuer is null || !File.Exists(issuer))
        {
            Console.WriteLine("SELFTEST SKIPPED: issuer not found");
            return 0;
        }
        var directory = Directory.CreateTempSubdirectory("lk-host-");
        try
        {
            var privatePath = Path.Combine(directory.FullName, "issuer.secret");
            var publicKey = Run(issuer, "keygen", privatePath);
            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var claims = new
            {
                schema = 1,
                license_id = "host-selftest",
                product = "com.example.host",
                tier = "pro",
                features = new[] { "export" },
                issued_at = now - 10,
                not_before = now - 10,
                expires_at = now + 300,
                device_id = "host-device",
            };
            var claimsPath = Path.Combine(directory.FullName, "claims.json");
            File.WriteAllText(claimsPath, JsonSerializer.Serialize(claims));
            var token = Run(issuer, "issue", privatePath, "k1", claimsPath);
            var keys = new[] { new TrustedKey("k1", publicKey) };

            var results = new (string Name, Status Expected, Status Actual)[]
            {
                ("valid", Status.Valid, LicenseKit.Check(token, keys, "com.example.host", "host-device", "export")),
                ("wrong-product", Status.WrongProduct, LicenseKit.Check(token, keys, "com.other", "host-device", "export")),
                ("feature-denied", Status.FeatureDenied, LicenseKit.Check(token, keys, "com.example.host", "host-device", "premium")),
                ("wrong-device", Status.WrongDevice, LicenseKit.Check(token, keys, "com.example.host", "other", "export")),
                ("tampered", Status.InvalidSignature, LicenseKit.Check(Tamper(token), keys, "com.example.host", "host-device", "export")),
            };

            var failed = 0;
            foreach (var (name, expected, actual) in results)
            {
                if (expected != actual) failed++;
                Console.WriteLine($"{name}: {actual} (expected {expected})");
            }
            if (failed > 0)
            {
                Console.WriteLine("SELFTEST FAILED");
                return 1;
            }
            Console.WriteLine("SELFTEST OK");
            return 0;
        }
        finally
        {
            try { directory.Delete(true); } catch (IOException) { }
        }
    }

    private static string Run(string executable, params string[] arguments)
    {
        var info = new ProcessStartInfo(executable)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        foreach (var argument in arguments) info.ArgumentList.Add(argument);
        using var process = Process.Start(info)
            ?? throw new InvalidOperationException($"failed to start {executable}");
        var stdout = process.StandardOutput.ReadToEnd().Trim();
        var stderr = process.StandardError.ReadToEnd().Trim();
        process.WaitForExit();
        if (process.ExitCode != 0)
            throw new InvalidOperationException($"{executable} failed: {stderr}");
        return stdout;
    }

    private static string? FindIssuer()
    {
        var name = OperatingSystem.IsWindows() ? "licensekit-issuer.exe" : "licensekit-issuer";
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var candidate = Path.Combine(dir.FullName, "target", "release", name);
            if (File.Exists(candidate)) return candidate;
        }
        return null;
    }

    private static string Tamper(string token)
    {
        var parts = token.Split('.');
        parts[2] = (parts[2][0] == 'A' ? "B" : "A") + parts[2][1..];
        return string.Join('.', parts);
    }

    private static int Usage()
    {
        Console.Error.WriteLine(
            "usage: host verify --license FILE [--feature NAME] [--device ID] [--last-seen UNIX]");
        return 2;
    }
}
