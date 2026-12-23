var builder = WebApplication.CreateBuilder(args);
builder.Services.AddSignalR();
builder.Services.AddAuthentication().AddJwtBearer();
var app = builder.Build();
app.MapHub<ChatHub>("/hubs/chat");
app.MapHub<StatusHub>("/hubs/status").RequireAuthorization();
app.MapPost("/notify", async (IHubContext<ChatHub> hub) => { await hub.Clients.All.SendAsync("Notice", "hi"); return Results.Ok(); });
app.MapControllers();
app.Run();
