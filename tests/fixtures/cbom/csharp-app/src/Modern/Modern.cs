using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Modes;

namespace Example.Modern
{
    public class Modern
    {
        public ECDsa SigningKey() => ECDsa.Create(ECCurve.NamedCurves.nistP384);

        public MLKem Kem() => MLKem.GenerateKey(MLKemAlgorithm.MLKem768);

        public byte[] Seal(byte[] key, byte[] nonce, byte[] text, byte[] tag, byte[] output)
        {
            using var gcm = new AesGcm(key, 16);
            gcm.Encrypt(nonce, text, output, tag);
            return output;
        }

        public TokenValidationParameters Validation() => new TokenValidationParameters
        {
            ValidAlgorithms = new[] { SecurityAlgorithms.EcdsaSha384, "none" },
        };

        public void Bouncy()
        {
            var cipher = new GcmBlockCipher(new AesEngine());
            var mac = new HMac(new Sha256Digest());
            var ecb = new PaddedBufferedBlockCipher(new DesEdeEngine());
        }

        public int Roll() => RandomNumberGenerator.GetInt32(6);
    }
}
