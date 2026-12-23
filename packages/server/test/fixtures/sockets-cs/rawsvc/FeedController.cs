using System.Net.WebSockets;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("feed")]
public class FeedController : ControllerBase
{
    [HttpGet("private")]
    [Authorize(Roles = "trader")]
    public async Task Private()
    {
        using var ws = await HttpContext.WebSockets.AcceptWebSocketAsync();
        await Relay(ws);
    }

    [HttpGet("public")]
    public async Task Public()
    {
        using var ws = await HttpContext.WebSockets.AcceptWebSocketAsync();
    }

    [HttpGet("list")]
    public IActionResult List() => Ok();

    private async Task Relay(WebSocket ws)
    {
        using var upstream = new ClientWebSocket();
        await upstream.ConnectAsync(new Uri("wss://prices.internal/stream"), CancellationToken.None);
        await upstream.SendAsync(new byte[1], WebSocketMessageType.Text, true, CancellationToken.None);
    }
}
