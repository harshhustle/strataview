using System.Security.Cryptography;
using System.Text;

namespace Vault.Api.Security;

public static class Ciphers
{
    public static byte[] EncryptRecord(byte[] data)
    {
        using var aes = Aes.Create(); // expect: R15, R21
        aes.Mode = CipherMode.ECB;
        aes.Key = Encoding.UTF8.GetBytes("0123456789abcdef");
        return aes.CreateEncryptor().TransformFinalBlock(data, 0, data.Length);
    }

    public static byte[] LegacyEncrypt(byte[] data, byte[] key, byte[] iv)
    {
        using var des = DES.Create(); // expect: R15
        return des.CreateEncryptor(key, iv).TransformFinalBlock(data, 0, data.Length);
    }

    public static RSA SigningKey() => new RSACryptoServiceProvider(1024); // expect: R16
}
