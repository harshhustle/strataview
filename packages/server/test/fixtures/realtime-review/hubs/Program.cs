using Microsoft.AspNetCore.SignalR;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddSignalR();
var app = builder.Build();
app.MapHub<AHub>(Routes.Ops);
app.MapHub<BHub>("/b");
app.MapHub<CHub>(builder.Configuration["HubPath"]);
app.MapGet(Routes.Status, () => "ok");
app.Run();

public static class Routes
{
    public const string Root = "/rt";
    public const string Ops = "/ops";
    public const string Status = Root + "/status";
}
public class AHub : Hub { public Task A(string id) => Clients.All.SendAsync("did", id); }
public class BHub : Hub { public Task B(string id) => Task.CompletedTask; }
public class CHub : Hub { public Task C(string id) => Task.CompletedTask; }
