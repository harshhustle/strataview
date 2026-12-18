using Accounts.Core.Data;
using Accounts.Core.Services;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
builder.Services.AddDbContext<AccountsDb>(o => o.UseNpgsql(builder.Configuration.GetConnectionString("Accounts")));
builder.Services.AddHttpClient<IAuditClient, AuditClient>(c => c.BaseAddress = new Uri(builder.Configuration["Audit:BaseUrl"]));
builder.Services.AddScoped<IAccountService, AccountService>();
var app = builder.Build();
app.MapControllers();
app.MapGet("/health", () => Results.Ok("ok"));
app.Run();
