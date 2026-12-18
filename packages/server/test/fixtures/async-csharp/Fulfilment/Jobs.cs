using Hangfire;
using StackExchange.Redis;

namespace Fulfilment;

public class StockSync
{
    private readonly IConnectionMultiplexer _redis;
    public StockSync(IConnectionMultiplexer redis) { _redis = redis; }

    public void Run()
    {
        _redis.GetSubscriber().Publish(RedisChannel.Literal(Contracts.Channels.StockChanged), "sync");
    }
}

public static class JobSetup
{
    public static void Register()
    {
        RecurringJob.AddOrUpdate<StockSync>("stock-sync", x => x.Run(), "*/30 * * * *");
    }
}
