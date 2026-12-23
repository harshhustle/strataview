using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.SignalR;

public record ChatMessage(string Room, string Text);

public class ChatHub : Hub
{
    private readonly HttpClient _http;
    public ChatHub(HttpClient http) { _http = http; }

    public override async Task OnConnectedAsync() { await Clients.Caller.SendAsync("Welcome"); }

    public async Task SendMessage(ChatMessage message)
    {
        await _http.PostAsJsonAsync("http://archive/api/messages", message);
        await Clients.Group(message.Room).SendAsync("ReceiveMessage", message);
    }

    [Authorize(Roles = "Moderator")]
    [HubMethodName("remove")]
    public async Task RemoveUser(string userId) { await Clients.All.SendAsync("UserRemoved", userId); }

    private void Helper() { }
}

public interface IStatusClient { Task Changed(string state); }

public class StatusHub : Hub<IStatusClient>
{
    public async Task Report(string state) { await Clients.Others.Changed(state); }
}

[ApiController]
[Route("api/broadcast")]
public class BroadcastController : ControllerBase
{
    private readonly IHubContext<ChatHub> _hub;
    public BroadcastController(IHubContext<ChatHub> hub) { _hub = hub; }

    [HttpPost]
    public async Task<IActionResult> Post() { await _hub.Clients.All.SendAsync("Announcement", "hi"); return Ok(); }
}
