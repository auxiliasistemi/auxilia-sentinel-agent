using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace AuxiliaSentinel.BackupAgent;

public static class AgentInfo
{
    public const string Version = "0.1.0";
    public const string ServiceName = "AuxiliaSentinelBackupAgent";
}

/// <summary>Raccolta inventario reale: hostname, SO, IP, volumi e spazio.</summary>
public static class Inventory
{
    public static string OsDescription() => RuntimeInformation.OSDescription;

    public static object Collect(AgentIdentity id) => new
    {
        agentId = id.AgentId,
        hostname = Environment.MachineName,
        os = OsDescription(),
        version = AgentInfo.Version,
        ips = LocalIPv4(),
        volumes = Volumes(),
    };

    public static List<string> LocalIPv4()
    {
        var list = new List<string>();
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                    if (ua.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(ua.Address))
                        list.Add(ua.Address.ToString());
            }
        }
        catch { /* inventario best-effort */ }
        return list.Distinct().ToList();
    }

    public static List<object> Volumes()
    {
        var list = new List<object>();
        try
        {
            foreach (var d in DriveInfo.GetDrives())
            {
                if (!d.IsReady) continue;
                list.Add(new
                {
                    name = d.Name,
                    type = d.DriveType.ToString(),
                    fileSystem = SafeFormat(d),
                    totalBytes = d.TotalSize,
                    freeBytes = d.AvailableFreeSpace,
                });
            }
        }
        catch { }
        return list;
    }

    private static string SafeFormat(DriveInfo d)
    {
        try { return d.DriveFormat; } catch { return ""; }
    }
}
