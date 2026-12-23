using Hubs;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddSignalR();
builder.Services.AddAuthentication("Bearer").AddJwtBearer(o => { });
var app = builder.Build();
app.MapHub<OpenHub>("/hubs/open");
app.MapHub<MappedHub>("/hubs/mapped").RequireAuthorization();
app.MapHub<MarkedHub>("/hubs/marked");
app.MapHub<HeaderHub>("/hubs/header");
app.MapHub<AbortHub>("/hubs/abort");
app.MapPost("/notify", async (Microsoft.AspNetCore.SignalR.IHubContext<Hubs.MarkedHub, IFeedClient> hub) => { await hub.Clients.All.PriceChanged("x"); });
app.Run();
