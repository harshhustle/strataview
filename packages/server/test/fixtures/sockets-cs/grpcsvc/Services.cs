using Grpc.Core;
using Grpc.Core.Interceptors;
using Microsoft.AspNetCore.Authorization;

public class QuotesService : Quotes.QuotesBase
{
    private readonly HttpClient _http;
    public QuotesService(HttpClient http) { _http = http; }

    public override async Task<Quote> Get(QuoteRequest request, ServerCallContext context)
    {
        await _http.GetAsync("http://pricing/api/prices");
        return new Quote();
    }

    public override async Task Watch(QuoteRequest request, IServerStreamWriter<Quote> stream, ServerCallContext context)
    {
        await stream.WriteAsync(new Quote());
    }
}

public class AdminService : Admin.AdminBase
{
    public override Task<Quote> Reset(ResetRequest request, ServerCallContext context) => Task.FromResult(new Quote());

    [AllowAnonymous]
    public override Task<Quote> Status(ResetRequest request, ServerCallContext context) => Task.FromResult(new Quote());
}

// Unary calls only: a stream does not pass through this handler.
public class KeyInterceptor : Interceptor
{
    private readonly IConfiguration _config;
    public KeyInterceptor(IConfiguration config) { _config = config; }

    public override async Task<TResponse> UnaryServerHandler<TRequest, TResponse>(TRequest request, ServerCallContext context, UnaryServerMethod<TRequest, TResponse> continuation)
    {
        if (context.RequestHeaders.GetValue("x-api-key") != _config["ApiKey"])
            throw new RpcException(new Status(StatusCode.Unauthenticated, "no key"));
        return await continuation(request, context);
    }
}
