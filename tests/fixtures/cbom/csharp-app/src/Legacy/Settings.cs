namespace Example.Legacy;

public static class Settings
{
    // No using directive: System.Security.Authentication comes from App.csproj,
    // System.Security.Cryptography from GlobalUsings.cs.
    public static SslProtocols Protocols = SslProtocols.Tls11 | SslProtocols.Tls12;

    public static byte[] Hash(byte[] data) => SHA1.HashData(data);

    public static bool IsLegacy(SslProtocols p) => p == SslProtocols.Tls;
}
