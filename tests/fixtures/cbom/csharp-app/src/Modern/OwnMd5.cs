namespace Example.Modern;

// A project type called MD5 shadows System.Security.Cryptography.MD5
// (imported for this file by GlobalUsings.cs).
public static class MD5
{
    public static MD5Like Create() => new MD5Like();
}

public sealed class MD5Like { }

public static class UsesOwn
{
    public static object Make() => MD5.Create();
}
