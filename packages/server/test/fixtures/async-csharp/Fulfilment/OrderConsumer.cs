using Confluent.Kafka;
using Azure.Messaging.ServiceBus;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Hosting;

namespace Fulfilment;

public class OrderConsumer : BackgroundService
{
    private readonly IConsumer<string, string> _consumer;
    private readonly ServiceBusClient _bus;

    public OrderConsumer(IConsumer<string, string> consumer, ServiceBusClient bus)
    {
        _consumer = consumer;
        _bus = bus;
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        _consumer.Subscribe("orders");
        var sender = _bus.CreateSender("shipments");
        while (!ct.IsCancellationRequested)
        {
            var result = _consumer.Consume(ct);
            using var cmd = new SqlCommand("INSERT INTO fulfilments (order_id) VALUES (@id)");
            await sender.SendMessageAsync(new ServiceBusMessage(result.Message.Value));
        }
    }
}
