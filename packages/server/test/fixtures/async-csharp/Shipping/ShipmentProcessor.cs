using Azure.Messaging.ServiceBus;
using MassTransit;
using StackExchange.Redis;

namespace Shipping;

public record ShipmentBooked(string Id);

public class ShipmentProcessor
{
    private readonly IPublishEndpoint _publish;
    private readonly ServiceBusProcessor _processor;

    public ShipmentProcessor(ServiceBusClient client, IPublishEndpoint publish, IConnectionMultiplexer redis)
    {
        _publish = publish;
        _processor = client.CreateProcessor("shipments");
        _processor.ProcessMessageAsync += OnShipment;
        redis.GetSubscriber().Subscribe(RedisChannel.Pattern("stock.*"), (channel, message) => Console.WriteLine(message));
    }

    private async Task OnShipment(ProcessMessageEventArgs args)
    {
        await _publish.Publish(new ShipmentBooked(args.Message.MessageId));
    }
}

public class ShipmentBookedConsumer : IConsumer<ShipmentBooked>
{
    public Task Consume(ConsumeContext<ShipmentBooked> context) => Task.CompletedTask;
}
