using System.Security.Cryptography;

namespace Vault.Api.Security;

public static class Codes
{
    public static string GenerateResetCode()
    {
        var code = new Random().Next(100000, 999999); // expect: R20
        return code.ToString();
    }

    public static string ApiKey() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    public static int Jitter() => Random.Shared.Next(100);
}
