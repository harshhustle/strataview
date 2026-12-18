using System.Security.Cryptography;

namespace Vault.Api.Security;

public static class ETag
{
    public static string Of(byte[] body) => Convert.ToHexString(SHA1.HashData(body));
}
