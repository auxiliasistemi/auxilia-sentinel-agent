using AuxiliaSentinel.BackupAgent;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.WindowsServices;

// Con un verbo: esecuzione da riga di comando (arruolamento, backup, collaudo).
if (args.Length > 0)
{
    try
    {
        return await Cli.RunAsync(args);
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine($"ERRORE: {ex.Message}");
        return 1;
    }
}

// Senza verbo: esecuzione come servizio Windows.
var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options => options.ServiceName = AgentInfo.ServiceName);
builder.Services.AddHostedService<Worker>();
builder.Build().Run();
return 0;
