using System.ComponentModel.DataAnnotations;
using Accounts.Core.Services;
using Microsoft.AspNetCore.Mvc;

namespace Accounts.Api.Controllers;

public record RegisterRequest([Required, EmailAddress] string Email, [Required, MinLength(12)] string Password);
public record LoginRequest([Required] string Email);

[ApiController]
[Route("api/[controller]")]
public class AccountsController : ControllerBase
{
    private readonly IAccountService _accounts;

    public AccountsController(IAccountService accounts)
    {
        _accounts = accounts;
    }

    [HttpPost("register")]
    public async Task<IActionResult> Register([FromBody] RegisterRequest req)
    {
        var id = await _accounts.RegisterAsync(req.Email, req.Password);
        return Created($"/api/accounts/{id}", new { id });
    }

    [HttpPost("login")]
    public async Task<IActionResult> Login([FromBody] LoginRequest req)
    {
        var token = await _accounts.LoginAsync(req.Email);
        return Ok(new { token });
    }

    [HttpGet("{id:int}")]
    public IActionResult Show(int id) => Ok(new { id });
}
