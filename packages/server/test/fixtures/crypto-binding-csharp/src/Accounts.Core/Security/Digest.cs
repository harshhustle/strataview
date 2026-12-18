using System.Security.Cryptography;
using System.Text;

namespace Accounts.Core.Security;

public static class Digest
{
    public static byte[] Salt(string value) => SHA256.HashData(Encoding.UTF8.GetBytes(value));
}
