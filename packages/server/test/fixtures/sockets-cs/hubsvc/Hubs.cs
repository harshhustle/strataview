using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.SignalR;

namespace Hubs;

public interface IFeedClient { Task PriceChanged(string symbol); }

public class OpenHub : Hub
{
    public async Task Say(string room, string text)
    {
        var group = Clients.Group(room);
        await group.SendAsync("said", text);
    }

    [Authorize]
    public Task Delete(string id) => this.Clients.All.SendAsync("deleted", id);
}

public class MappedHub : Hub
{
    public Task Ping() => Clients.Caller.SendAsync("pong");
}

[Authorize]
public class MarkedHub : Hub<IFeedClient>
{
    public Task Subscribe(string symbol) => Clients.Caller.PriceChanged(symbol);
}

// Reads the header for the log and lets everybody stay.
public class HeaderHub : Hub
{
    public override async Task OnConnectedAsync()
    {
        var token = Context.GetHttpContext().Request.Headers["Authorization"];
        await base.OnConnectedAsync();
    }
    public Task Ping() => Clients.Caller.SendAsync("pong");
}

public class AbortHub : Hub
{
    public override async Task OnConnectedAsync()
    {
        if (!Context.User.Identity.IsAuthenticated)
        {
            Context.Abort();
            return;
        }
        await base.OnConnectedAsync();
    }
    public Task Ping() => Clients.Caller.SendAsync("pong");
}
