// Test sample of sideload-kit: ordinary ways in which .NET programs hide texts. All addresses are invented; the library is never run by slk.
using System; using System.Collections.Generic; using System.IO; using System.IO.Compression; using System.Linq; using System.Reflection; using System.Security.Cryptography; using System.Text;
#pragma warning disable
namespace Made.Hide {
  public static class Simple {
    public static string Xor(string s, int k) { var b = new StringBuilder(); foreach (char c in s) b.Append((char)(c ^ k)); return b.ToString(); }
    public static string XorKey(string s, string key) { var b = Convert.FromBase64String(s); var k = Encoding.UTF8.GetBytes(key); for (int i = 0; i < b.Length; i++) b[i] = (byte)(b[i] ^ k[i % k.Length]); return Encoding.UTF8.GetString(b); }
    public static string Shift(string s) { char[] c = s.ToCharArray(); for (int i = 0; i < c.Length; i++) c[i] = (char)(c[i] - 3); Array.Reverse(c); return new string(c); }
    public static string Hex(string s) { var r = new byte[s.Length / 2]; for (int i = 0; i < r.Length; i++) r[i] = Convert.ToByte(s.Substring(i * 2, 2), 16); return Encoding.ASCII.GetString(r); }
    public static string Numbers(int[] n) { string r = ""; for (int i = 0; i < n.Length; i++) r += ((char)(n[i] / 7 - i)).ToString(); return r; }
    public static string Guarded(string s) { try { return Hex(s); } catch { return s; } finally { GC.KeepAlive(s); } }
    public static string Rot(string s) { return new string(s.Select(c => c).ToArray()); }
    public static string UseXor() { return Xor("\u007fccg-88oxe9ra~{:\u007fxdc9ubmm8v9ror", 23); }
    public static string UseXorKey() { return XorKey("G0cXAkBOXBwbHUEfFkpNF0UdHx4LHUAAXVEWCElbGA==", "s3cr3t"); }
    public static string UseShift() { return Shift("v2}}xe1wvrk0olyh1wilkv22=swwk"); }
    public static string UseHex() { return Hex("687474703A2F2F6865782E6576696C2D686F73742E62757A7A2F68"); }
    public static string UseNumbers() { return Numbers(new int[] { 728, 819, 826, 805, 434, 364, 371, 819, 875, 826, 756, 784, 882, 896, 420, 812, 938, 854, 882, 448, 868, 924, 959, 973, 490, 861, 1001, 1043, 1050, 532, 980 }); }
    public static string UseGuarded() { return Guarded("687474703a2f2f67756172642e6576696c2d686f73742e62757a7a2f67"); }
    public static string UseSwitch() { return Pick(2) ; }
    public static string Pick(int n) { switch (n) { case 0: return "a"; case 1: return "b"; case 2: return Xor("\u000b\u0017\u0017\u0013YLL\u0013\u000a\u0000\u0008M\u0006\u0015\u000a\u000fN\u000b\u000c\u0010\u0017M\u0001\u0016\u0019\u0019L\u0001", 99); default: return null; } }
  }
  public static class Table {
    static readonly byte[] data = { 62, 0, 171, 196, 177, 198, 179, 200, 185, 202, 241, 204, 226, 206, 224, 208, 165, 210, 178, 212, 183, 214, 187, 216, 188, 218, 245, 220, 184, 222, 169, 224, 136, 226, 143, 228, 200, 230, 143, 232, 134, 234, 152, 236, 153, 238, 193, 240, 147, 242, 134, 244, 143, 246, 141, 248, 214, 250, 148, 252, 147, 254, 154, 0, 42, 0, 176, 196, 160, 198, 164, 200, 166, 202, 165, 204, 169, 206, 225, 208, 180, 210, 165, 212, 188, 214, 187, 216, 244, 218, 179, 220, 178, 222, 172, 224, 149, 226, 205, 228, 135, 230, 146, 232, 147, 234, 145, 236 }; static readonly Dictionary<int, string> cache = new Dictionary<int, string>();
    public static string Get(int id) { lock (cache) { string s; if (cache.TryGetValue(id, out s)) return s; int o = id ^ 0x5A5A; int n = data[o] | data[o + 1] << 8; var b = new byte[n]; Buffer.BlockCopy(data, o + 2, b, 0, n); for (int i = 0; i < n; i++) b[i] ^= (byte)(0xC3 + i); s = Encoding.Unicode.GetString(b); cache[id] = s; return s; } }
    public static string UseFirst() { return Get(0x5A5A); }
    public static string UseSecond() { return Get(23066); }
    public static void Unknown(int id) { Console.WriteLine(Get(id)); }
  }
  public class Aes256 {                       // the way of a widespread family of remote control tools
    readonly byte[] key, auth; static readonly byte[] Salt = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32 };
    public Aes256(string master) { using (var d = new Rfc2898DeriveBytes(master, Salt, 50000)) { key = d.GetBytes(32); auth = d.GetBytes(64); } }
    public string Decrypt(string s) { return Encoding.UTF8.GetString(Decrypt(Convert.FromBase64String(s))); }
    public byte[] Decrypt(byte[] input) {
      if (input == null) throw new ArgumentNullException("input");
      using (var ms = new MemoryStream(input)) using (var aes = new AesCryptoServiceProvider()) {
        aes.KeySize = 256; aes.BlockSize = 128; aes.Mode = CipherMode.CBC; aes.Padding = PaddingMode.PKCS7; aes.Key = key;
        using (var h = new HMACSHA256(auth)) { var hash = h.ComputeHash(ms.ToArray(), 32, ms.ToArray().Length - 32); var got = new byte[32]; ms.Read(got, 0, got.Length); if (!Same(hash, got)) throw new CryptographicException("bad"); }
        var iv = new byte[16]; ms.Read(iv, 0, 16); aes.IV = iv;
        using (var cs = new CryptoStream(ms, aes.CreateDecryptor(), CryptoStreamMode.Read)) { var t = new byte[ms.Length - 16 + 1]; var d = new byte[cs.Read(t, 0, t.Length)]; Buffer.BlockCopy(t, 0, d, 0, d.Length); return d; }
      }
    }
    static bool Same(byte[] a, byte[] b) { bool r = true; for (int i = 0; i < a.Length; i++) if (a[i] != b[i]) r = false; return r; }
    public string Encrypt(string s) { using (var aes = new AesCryptoServiceProvider()) { aes.Key = key; aes.GenerateIV(); var c = aes.CreateEncryptor().TransformFinalBlock(Encoding.UTF8.GetBytes(s), 0, Encoding.UTF8.GetByteCount(s)); var x = aes.IV.Concat(c).ToArray(); using (var h = new HMACSHA256(auth)) return Convert.ToBase64String(h.ComputeHash(x).Concat(x).ToArray()); } }
  }
  public static class Settings {
    public static string Key = "S0VZLU1BREUtVVAtRk9SLVRFU1Q=", Hosts = "vNX3hlQN2M4Uhtz32PeapOiEhoyIclI8YhlYno+3mweWZ7AtiehHV2VAFwQIp+nVaS88CP0jVwq220VRvrLs4YOft+Gi/g9hsmYmzA2UCaI=", Ports = "2NsBA5qRxHtJ1r3/z0TmzNArucwphq8Ismg63qiC4CT/cK5KNMYFAuHsrLHy+NcJYOwsfH07j+i0N3OVlf9HuA==", Id; public static Aes256 aes;
    public static bool Load() { try { Key = Encoding.UTF8.GetString(Convert.FromBase64String(Key)); aes = new Aes256(Key); Ports = aes.Decrypt(Ports); Hosts = aes.Decrypt(Hosts); Id = Environment.MachineName; return true; } catch { return false; } }
  }
  public static class Ciphers {
    public static string Triple(string s, string pw) { var k = new MD5CryptoServiceProvider().ComputeHash(Encoding.UTF8.GetBytes(pw)); var t = new TripleDESCryptoServiceProvider(); t.Key = k; t.Mode = CipherMode.ECB; t.Padding = PaddingMode.PKCS7; var b = Convert.FromBase64String(s); return Encoding.UTF8.GetString(t.CreateDecryptor().TransformFinalBlock(b, 0, b.Length)); }
    public static string Classic(string s, string pw, string salt, string iv) { var d = new PasswordDeriveBytes(pw, Encoding.ASCII.GetBytes(salt), "SHA1", 2); var k = d.GetBytes(256 / 8); var r = new RijndaelManaged(); r.Mode = CipherMode.CBC; var ms = new MemoryStream(Convert.FromBase64String(s)); var cs = new CryptoStream(ms, r.CreateDecryptor(k, Encoding.ASCII.GetBytes(iv)), CryptoStreamMode.Read); var b = new byte[ms.Length]; int n = cs.Read(b, 0, b.Length); ms.Close(); cs.Close(); return Encoding.UTF8.GetString(b, 0, n); }
    public static string Zipped(string s) { using (var g = new GZipStream(new MemoryStream(Convert.FromBase64String(s)), CompressionMode.Decompress)) using (var o = new MemoryStream()) { g.CopyTo(o); return Encoding.UTF8.GetString(o.ToArray()); } }
    public static string UseTriple() { return Triple("6e710KC61KMtCCayUHJLaPXL7WbBn3vkMIvKJAmP0zzcwJ2U8PhefA==", "hunter2"); }
    public static string UseClassic() { return Classic("5PCzIrWUh3VWMViZmrO65q4+8nWnLkZA2Em24KBPHycGVgqE1YHYDFF46yciV1cc", "pass", "saltsalt", "@1B2c3D4e5F6g7H8"); }
    public static string UseZipped() { return Zipped("H4sIAAAAAAAAE8soKSmw0tevyiwoSE3RSy3LzNHNyC8u0UsqrarSrwIAKu8Uwh4AAAA="); }
  }
  public static class Carried {
    static byte[] Open(string name, byte key) { using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream(name)) { var b = new byte[s.Length]; s.Read(b, 0, b.Length); for (int i = 0; i < b.Length; i++) b[i] = (byte)(b[i] ^ key ^ i); return b; } }
    public static Assembly Start() { return Assembly.Load(Open("stuff", 0x41)); }
  }
  public static class Stops {
    public static string FromFile(string p) { return File.ReadAllText(p); }
    public static string UseFile() { return FromFile("/etc/hosts"); }
    public static string UseHost() { return Simple.Xor(Environment.MachineName, 1); }
    public static string Forever(int n) { while (n != 7) n ^= 2; return "never"; }
    public static string UseForever() { return Forever(4); }
    public static string Plain(string s) { return "https://plain.evil-host.buzz/" + s; }
    public static string UsePlain() { return Plain("x"); }
  }
}
