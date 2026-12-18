using System.IdentityModel.Tokens.Jwt;
using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace Vault.Api.Security;

public class Tokens
{
    public string Issue(string sub)
    {
        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes("this-is-a-hardcoded-signing-key")); // expect: R21
        var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);
        return new JwtSecurityTokenHandler().WriteToken(new JwtSecurityToken(signingCredentials: creds));
    }

    public TokenValidationParameters Lax() => new TokenValidationParameters // expect: R18
    {
        RequireSignedTokens = false,
        ValidateIssuer = false,
    };

    public string Subject(string token) => new JwtSecurityTokenHandler().ReadJwtToken(token).Subject; // expect: R18
}
