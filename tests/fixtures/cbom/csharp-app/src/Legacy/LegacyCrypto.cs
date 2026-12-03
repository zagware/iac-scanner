using System;
using System.Net;
using System.Security.Cryptography;

namespace Example.Legacy;

// MD5.Create() in a comment is not code.
public sealed class LegacyCrypto
{
    private const int LegacyBits = 1024;

    public byte[] Fingerprint(byte[] data)
    {
        using var md5 = MD5.Create();
        return md5.ComputeHash(data);
    }

    public byte[] EncryptBlock(byte[] key, byte[] block)
    {
        using var aes = Aes.Create();
        aes.Mode = CipherMode.ECB;
        aes.KeySize = 128;
        aes.Key = key;
        return aes.CreateEncryptor().TransformFinalBlock(block, 0, block.Length);
    }

    public RSA WeakKey() => RSA.Create(LegacyBits);

    public byte[] Sign(RSA rsa, byte[] data) =>
        rsa.SignData(data, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1);

    public byte[] DeriveKey(string password, byte[] salt)
    {
        using var kdf = new Rfc2898DeriveBytes(password, salt, 1000);
        return kdf.GetBytes(32);
    }

    public byte[] Mac(byte[] key, byte[] data) => new HMACSHA1(key).ComputeHash(data);

    public void Pin()
    {
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls | SecurityProtocolType.Tls12;
        string label = $"{MD5.Create()}";
    }
}
