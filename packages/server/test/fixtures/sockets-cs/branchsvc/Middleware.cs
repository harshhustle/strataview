public class ApiKeyMiddleware
{
    private readonly RequestDelegate _next;
    private readonly IConfiguration _config;
    public ApiKeyMiddleware(RequestDelegate next, IConfiguration config) { _next = next; _config = config; }

    public async Task InvokeAsync(HttpContext context)
    {
        if (context.Request.Headers["X-Api-Key"] != _config["ApiKey"])
        {
            context.Response.StatusCode = 401;
            return;
        }
        await _next(context);
    }
}

public class SocketMiddleware
{
    private readonly RequestDelegate _next;
    public SocketMiddleware(RequestDelegate next) { _next = next; }

    public async Task InvokeAsync(HttpContext context)
    {
        if (!context.Request.Path.StartsWithSegments("/classic"))
        {
            await _next(context);
            return;
        }
        using var ws = await context.WebSockets.AcceptWebSocketAsync();
    }
}
