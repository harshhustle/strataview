using System.Security.Cryptography;
using System.Text;

namespace Vault.Api.Security;

public static class Passwords
{
    public static byte[] HashPassword(string password)
    {
        using var md5 = MD5.Create(); // expect: R15
        return md5.ComputeHash(Encoding.UTF8.GetBytes(password));
    }

    public static byte[] DerivePasswordKey(string password, byte[] salt)
    {
        using var kdf = new Rfc2898DeriveBytes(password, salt); // expect: R17
        return kdf.GetBytes(32);
    }

    public static byte[] StrongPasswordKey(string password, byte[] salt) =>
        Rfc2898DeriveBytes.Pbkdf2(password, salt, 600_000, HashAlgorithmName.SHA256, 32);
}
