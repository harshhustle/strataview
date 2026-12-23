using System.Net.WebSockets;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication.JwtBearer;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(o => { });
var app = builder.Build();
app.UseWebSockets();
app.UseAuthentication();
app.UseAuthorization();
app.UseWhen(c => c.Request.Path.StartsWithSegments("/admin"), b => b.UseMiddleware<AdminMiddleware>());
app.MapControllers();

app.Map("/ws/open", async (HttpContext context) =>
{
    if (!context.WebSockets.IsWebSocketRequest) { context.Response.StatusCode = 400; return; }
    using var ws = await context.WebSockets.AcceptWebSocketAsync();
    await Echo(ws);
});

app.MapGet("/ws/secure", async (HttpContext context) =>
{
    using var ws = await context.WebSockets.AcceptWebSocketAsync();
    await Echo(ws);
}).RequireAuthorization();

app.MapGet("/ws/user", async (HttpContext context) =>
{
    if (context.User.Identity?.IsAuthenticated != true)
    {
        context.Response.StatusCode = 401;
        return;
    }
    using var ws = await context.WebSockets.AcceptWebSocketAsync();
});

// Writes the status and accepts all the same.
app.MapGet("/ws/fallthrough", async (HttpContext context) =>
{
    if (!context.User.Identity.IsAuthenticated)
    {
        context.Response.StatusCode = 401;
    }
    using var ws = await context.WebSockets.AcceptWebSocketAsync();
});

// The wrong way round: signed-in callers are turned away.
app.MapGet("/ws/inverted", async (HttpContext context) =>
{
    if (context.User.Identity.IsAuthenticated)
    {
        context.Response.StatusCode = 401;
        return;
    }
    using var ws = await context.WebSockets.AcceptWebSocketAsync();
});

// Logs a bad token and goes on.
app.Map("/ws/swallowed", async (HttpContext context) =>
{
    try { new JwtSecurityTokenHandler().ValidateToken(context.Request.Query["access_token"], rules, out var token); }
    catch (Exception e) { Console.WriteLine(e); }
    using var ws = await context.WebSockets.AcceptWebSocketAsync();
});

app.Map("/admin/ws", async (HttpContext context) =>
{
    using var ws = await context.WebSockets.AcceptWebSocketAsync();
});

app.MapGet("/health", () => "ok");
app.Run();

static async Task Echo(WebSocket ws)
{
    var buffer = new byte[4096];
    while (ws.State == WebSocketState.Open)
    {
        var result = await ws.ReceiveAsync(buffer, CancellationToken.None);
        var cmd = JsonSerializer.Deserialize<Command>(buffer.AsSpan(0, result.Count));
        await ws.SendAsync(buffer, WebSocketMessageType.Text, true, CancellationToken.None);
    }
}

public class AdminMiddleware
{
    private readonly RequestDelegate _next;
    private readonly IConfiguration _config;
    public AdminMiddleware(RequestDelegate next, IConfiguration config) { _next = next; _config = config; }

    public async Task InvokeAsync(HttpContext context)
    {
        if (context.Request.Headers["X-Token"] != _config["Token"]) { context.Response.StatusCode = 401; return; }
        await _next(context);
    }
}

public class Command
{
    public string Action { get; set; }
    public string OrderId { get; set; }
}
