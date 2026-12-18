using System.IdentityModel.Tokens.Jwt;
using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace Accounts.Core.Security;

public class TokenIssuer
{
    public string Issue(string subject)
    {
        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(Environment.GetEnvironmentVariable("JWT_SECRET")!));
        var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);
        var token = new JwtSecurityToken(claims: new[] { new System.Security.Claims.Claim("sub", subject) }, signingCredentials: creds);
        return new JwtSecurityTokenHandler().WriteToken(token);
    }
}
