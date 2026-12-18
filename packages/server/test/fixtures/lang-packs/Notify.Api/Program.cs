var builder = WebApplication.CreateBuilder(args);
builder.Services.AddAuthentication().AddJwtBearer(o => { o.Authority = "https://login.example.com"; });
builder.Services.AddAuthorization();
var app = builder.Build();

var api = app.MapGroup("/api").RequireAuthorization();
api.MapGet("/messages/{id:guid}", (Guid id) => Results.Ok(id));
api.MapPost("/messages", (SendRequest req) => Results.Accepted()).RequireAuthorization("Admin");
api.MapGet("/public/info", () => "info").AllowAnonymous();
app.MapGet("/healthz", () => "ok");
app.Run();

public record SendRequest(string To, string Body);
