using System.Security.Cryptography;
using Accounts.Core.Data;
using Accounts.Core.Security;
using Microsoft.EntityFrameworkCore;

namespace Accounts.Core.Services;

public interface IAccountService
{
    Task<int> RegisterAsync(string email, string password);
    Task<string> LoginAsync(string email);
}

public interface IAuditClient
{
    Task RecordAsync(string email);
}

public class AuditClient : IAuditClient
{
    private readonly HttpClient _http;
    public AuditClient(HttpClient http) { _http = http; }
    public async Task RecordAsync(string email) => await _http.PostAsJsonAsync("/events", new { email });
}

public class AccountService : IAccountService
{
    private readonly AccountsDb _db;
    private readonly IAuditClient _audit;
    private readonly TokenIssuer _tokens = new TokenIssuer();

    public AccountService(AccountsDb db, IAuditClient audit)
    {
        _db = db;
        _audit = audit;
    }

    public async Task<int> RegisterAsync(string email, string password)
    {
        var hash = Rfc2898DeriveBytes.Pbkdf2(password, Digest.Salt(email), 600000, HashAlgorithmName.SHA256, 32);
        var account = new Account { Email = email, PasswordHash = hash };
        _db.Accounts.Add(account);
        await _db.SaveChangesAsync();
        return account.Id;
    }

    public async Task<string> LoginAsync(string email)
    {
        var account = await _db.Accounts.FirstAsync(a => a.Email == email);
        await _audit.RecordAsync(email);
        Digest.Salt(email);
        return _tokens.Issue(account.Email);
    }
}
