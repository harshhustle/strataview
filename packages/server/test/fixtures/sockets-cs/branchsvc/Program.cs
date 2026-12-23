using System.Net.WebSockets;
using Microsoft.AspNetCore.Authorization;

var builder = WebApplication.CreateBuilder(args);
// Covers endpoints. A middleware branch is not an endpoint.
builder.Services.AddAuthorization(o => { o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build(); });
var app = builder.Build();
app.UseWebSockets();

app.Map("/branch", branch => branch.Run(async context =>
{
    using var ws = await context.WebSockets.AcceptWebSocketAsync();
}));

app.Map("/keyed", branch =>
{
    branch.UseMiddleware<ApiKeyMiddleware>();
    branch.Run(async context =>
    {
        using var ws = await context.WebSockets.AcceptWebSocketAsync();
    });
});

app.Use(async (context, next) =>
{
    if (context.Request.Path == "/inline")
    {
        using var ws = await context.WebSockets.AcceptWebSocketAsync();
    }
    else
    {
        await next();
    }
});

app.UseMiddleware<SocketMiddleware>();
app.Run();
