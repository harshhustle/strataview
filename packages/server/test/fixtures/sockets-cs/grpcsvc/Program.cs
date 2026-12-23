var builder = WebApplication.CreateBuilder(args);
builder.Services.AddGrpc(o => o.Interceptors.Add<KeyInterceptor>());
builder.Services.AddAuthentication("Bearer").AddJwtBearer(o => { });
var app = builder.Build();
app.MapGrpcService<QuotesService>();
app.MapGrpcService<AdminService>().RequireAuthorization();
app.Run();
