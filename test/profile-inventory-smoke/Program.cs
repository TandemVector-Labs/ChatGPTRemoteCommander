using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using RemoteCommander;

var temp = Path.Combine(Path.GetTempPath(), "rc-iso-inventory-fixture-" + Guid.NewGuid().ToString("N"));
var dir = Path.Combine(temp, "instances", "MMZ");
Directory.CreateDirectory(dir);
var config = Path.Combine(dir, "config.json");
var record = Path.Combine(dir, "instance.json");
try
{
    var bytes = Encoding.UTF8.GetBytes("""{"port":47836,"instance":{"profile":"MMZ","isolated":true}}""");
    // The fixture carries no Runtime API Key, tunnel data or private files.
    File.WriteAllBytes(config, bytes);
    var sha = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
    void WriteRecord(int port, string id, string hash, bool isolated = true)
       => File.WriteAllText(record, JsonSerializer.Serialize(new {
           schema=1, profile=id, isolated, enabled=true, mcpPort=port,
           configPath=config, configSha256=hash
       }));
    void Require(bool assertion, string name) {
        if (!assertion) throw new Exception("FAIL: " + name);
        Console.WriteLine("PASS " + name);
    }
    WriteRecord(47836, "MMZ", sha);
    Require(IsolatedProfileInventory.Discover(temp).Any(x => x.Name == "MMZ" && x.Port == 47836), "valid isolated instance");
    WriteRecord(47836, "MMZ", new string('0',64));
    Require(IsolatedProfileInventory.Discover(temp).Count == 0, "forged config SHA denied");
    WriteRecord(47836, "OTHER", sha);
    Require(IsolatedProfileInventory.Discover(temp).Count == 0, "wrong profile identity denied");
    WriteRecord(47831, "MMZ", sha);
    Require(IsolatedProfileInventory.Discover(temp).Count == 0, "primary shared port denied");
    WriteRecord(47836, "MMZ", sha, false);
    Require(IsolatedProfileInventory.Discover(temp).Count == 0, "non-isolated record denied");
    WriteRecord(47836, "MMZ", sha);
    File.AppendAllText(config, " ");
    Require(IsolatedProfileInventory.Discover(temp).Count == 0, "changed config bytes denied");
    // A junction in the *instances parent* cannot be detected by checking
    // the profile leaf alone. Prove the payload is otherwise valid and
    // refuse its redirected parent before any inventory JSON is read.
    File.WriteAllBytes(config, bytes);
    WriteRecord(47836, "MMZ", sha);
    var instances = Path.Combine(temp, "instances");
    var outside = Path.Combine(temp, "synthetic-external");
    Directory.Move(instances, outside);
    try
    {
        Directory.CreateSymbolicLink(instances, outside);
        Require(File.Exists(record), "synthetic aliased record is reachable");
        Require(IsolatedProfileInventory.Discover(temp).Count == 0,
            "junctioned instances root denied");
    }
    catch (UnauthorizedAccessException) when (OperatingSystem.IsWindows())
    {
        Console.WriteLine("SKIP junction test: OS symbolic-link privilege unavailable");
    }
    // Control Center routing metadata never comes from a redirected subtree.
    var routing = Path.Combine(temp, "routing");
    Directory.CreateDirectory(routing);
    var route = Path.Combine(routing, "MMZ.runtime.json");
    File.WriteAllText(route, """{"profile":"MMZ","port":47836}""");
    Require(DashboardRoutingFiles.VerifiedRoutingDirectory(temp) == routing,
        "normal Core routing directory admitted");
    using (var json = DashboardRoutingFiles.ReadJson(routing, route))
        Require(json?.RootElement.GetProperty("profile").GetString() == "MMZ",
            "ordinary bounded routing JSON admitted");
    File.WriteAllText(route, "{\"padding\":\"" + new string('x', 32769) + "\"}");
    Require(DashboardRoutingFiles.ReadJson(routing, route, 32768) is null,
        "labels' previous 32 KiB metadata limit remains enforced");
    using (var largeButWithinRouterBudget = DashboardRoutingFiles.ReadJson(routing, route))
        Require(largeButWithinRouterBudget is not null,
            "valid larger routing metadata uses separate 256 KiB bound");
    File.WriteAllText(route, new string('x', 262145));
    Require(DashboardRoutingFiles.ReadJson(routing, route) is null,
        "oversized routing JSON rejected before parsing");
    try
    {
        var externalFile = Path.Combine(temp, "routing-external.json");
        File.WriteAllText(externalFile, """{"profile":"FORGED"}""");
        var aliasFile = Path.Combine(routing, "aliased.runtime.json");
        File.CreateSymbolicLink(aliasFile, externalFile);
        Require(DashboardRoutingFiles.ReadJson(routing, aliasFile) is null,
            "routing leaf symlink to external owner data denied");
        File.Delete(aliasFile); // Remove only this disposable fixture link.
    }
    catch (UnauthorizedAccessException) when (OperatingSystem.IsWindows())
    {
        Console.WriteLine("SKIP routing leaf symlink: OS privilege unavailable");
    }
    try
    {
        var external = Path.Combine(temp, "routing-elsewhere");
        Directory.CreateDirectory(external);
        File.WriteAllText(Path.Combine(external, "MMZ.runtime.json"), "{}");
        File.Delete(route);
        Directory.Delete(routing);
        Directory.CreateSymbolicLink(routing, external);
        Require(File.Exists(Path.Combine(routing, "MMZ.runtime.json")),
            "synthetic routing Junction points outside Core state");
        Require(DashboardRoutingFiles.VerifiedRoutingDirectory(temp) is null,
            "external routing Junction rejected before enumeration");
    }
    catch (UnauthorizedAccessException) when (OperatingSystem.IsWindows())
    {
        Console.WriteLine("SKIP routing Junction test: OS symbolic-link privilege unavailable");
    }
    var live = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ChatGPTRemoteCommander");
    var liveRecord = Path.Combine(live,"instances","MMZ","instance.json");
    if (File.Exists(liveRecord))
        Require(IsolatedProfileInventory.Discover(live).Any(x => x.Name == "MMZ" && x.Port == 47836),
            "live MMZ inventory recognized");
    Console.WriteLine("ISOLATED_PROFILE_INVENTORY_TEST_PASS");
}
finally
{
    if (Directory.Exists(temp)) Directory.Delete(temp, true);
}