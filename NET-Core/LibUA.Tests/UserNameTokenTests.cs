using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using LibUA.Core;
using LibUA.Server;
using Microsoft.Extensions.Logging.Abstractions;

namespace LibUA.Tests
{
    /// <summary>
    /// The decrypted user-name token ends with the server nonce issued for
    /// this session. Verifying it prevents replaying a captured password
    /// blob in a new session. Both encodings exist in the wild: the length
    /// prefix includes the nonce (LibUA client) or excludes it (Part 4).
    /// </summary>
    [Collection("RawSockets")]
    public class UserNameTokenTests
    {
        private const int LengthPrefixSize = 4;
        private const int TrailingPaddingSize = 8;
        private const string TokenAlgorithm = Types.SignatureAlgorithmRsaOaep256;

        private static readonly MethodInfo? Decode = typeof(UASecurity)
            .GetMethod("TryDecodeUserNamePassword", BindingFlags.NonPublic | BindingFlags.Static);

        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void MatchingNonce_ExtractsPassword(bool includeNonceInLength)
        {
            var password = new byte[] { 0x41, 0x42, 0x43 };
            var nonce = new byte[] { 0x10, 0x11 };
            var decrypted = BuildToken(password, nonce, includeNonceInLength);

            Assert.True(TryDecode(decrypted, nonce, out var extracted));
            Assert.Equal(password, extracted);
        }

        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void ReplayedBlob_WithDifferentNonce_IsRejected(bool includeNonceInLength)
        {
            var password = new byte[] { 0x41, 0x42, 0x43 };
            var issuedNonce = new byte[] { 0x10, 0x11 };
            var decrypted = BuildToken(password, issuedNonce, includeNonceInLength);

            var replayNonce = new byte[] { 0x20, 0x21 };
            Assert.False(TryDecode(decrypted, replayNonce, out _));
        }

        [Theory]
        [InlineData(1000)]
        [InlineData(-1)]
        public void DeclaredLengthOutsidePayload_IsRejected(int declared)
        {
            var decrypted = new byte[LengthPrefixSize + 4];
            BitConverter.GetBytes(declared).CopyTo(decrypted, 0);

            Assert.False(TryDecode(decrypted, new byte[] { 0x10 }, out _));
        }

        [Fact]
        public void TruncatedToken_IsRejected()
        {
            var nonce = new byte[] { 0x10 };

            Assert.False(TryDecode(null, nonce, out _));
            Assert.False(TryDecode(Array.Empty<byte>(), nonce, out _));
            Assert.False(TryDecode(new byte[] { 1, 2, 3 }, nonce, out _));
        }

        [Fact]
        public void NonceBeyondPayload_IsRejected()
        {
            var password = new byte[] { 0x41, 0x42, 0x43 };
            var nonce = new byte[] { 0x10, 0x11 };
            var decrypted = new byte[LengthPrefixSize + password.Length];
            BitConverter.GetBytes(password.Length).CopyTo(decrypted, 0);
            password.CopyTo(decrypted, LengthPrefixSize);

            Assert.False(TryDecode(decrypted, nonce, out _));
        }

        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void ExactFitToken_WithoutPadding_IsAccepted(bool includeNonceInLength)
        {
            var password = new byte[] { 0x41, 0x42, 0x43 };
            var nonce = new byte[] { 0x10, 0x11 };
            var decrypted = BuildToken(password, nonce, includeNonceInLength, trailingPaddingSize: 0);

            Assert.True(TryDecode(decrypted, nonce, out var extracted));
            Assert.Equal(password, extracted);
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void MissingIssuedNonce_IsRejected(bool nullNonce)
        {
            var password = new byte[] { 0x41, 0x42, 0x43 };
            var decrypted = BuildToken(password, Array.Empty<byte>(), includeNonceInLength: false,
                trailingPaddingSize: 0);
            var nonce = nullNonce ? null : Array.Empty<byte>();

            Assert.False(TryDecode(decrypted, nonce, out var extracted));
            Assert.Null(extracted);
        }

        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void ValidUsernameToken_IsAccepted(bool includeNonceInLength)
        {
            using var server = new TestServer();
            using var client = new RawUaClient(server.Port);
            client.Hello();
            client.Open();
            client.CreateSession();

            var password = "secret";
            var ciphertext = EncryptPassword(password, client.ServerNonce,
                server.App.ApplicationCertificate!, includeNonceInLength);

            var response = client.ActivateUsername("operator", ciphertext, TokenAlgorithm);

            Assert.Equal((uint)MessageType.Message, RawUaClient.ReadMessageType(response));
            Assert.Equal(1, server.App.UserCallbacks);
            Assert.Equal("operator", server.App.LastUsernameToken?.Username);
            Assert.Equal(Encoding.UTF8.GetBytes(password), server.App.LastUsernameToken?.PasswordHash);
        }

        [Fact]
        public void AnonymousToken_IsAccepted()
        {
            using var server = new TestServer();
            using var client = new RawUaClient(server.Port);
            client.Hello();
            client.Open();
            client.CreateSession();

            var response = client.ActivateAnonymous();

            Assert.Equal((uint)MessageType.Message, RawUaClient.ReadMessageType(response));
            Assert.Equal(1, server.App.UserCallbacks);
        }

        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void ReplayedUsernameToken_AcrossSessions_IsRejected(bool includeNonceInLength)
        {
            using var server = new TestServer();
            var password = "secret";
            byte[] ciphertext;
            byte[] firstNonce;

            using (var first = new RawUaClient(server.Port))
            {
                first.Hello();
                first.Open();
                first.CreateSession();

                firstNonce = first.ServerNonce;
                ciphertext = EncryptPassword(password, firstNonce,
                    server.App.ApplicationCertificate!, includeNonceInLength);

                var response = first.ActivateUsername("operator", ciphertext, TokenAlgorithm);
                Assert.Equal((uint)MessageType.Message, RawUaClient.ReadMessageType(response));
            }

            Assert.Equal(1, server.App.UserCallbacks);

            using var second = new RawUaClient(server.Port);
            second.Hello();
            second.Open();
            second.CreateSession();

            Assert.False(firstNonce.SequenceEqual(second.ServerNonce));

            var replay = second.ActivateUsername("operator", ciphertext, TokenAlgorithm);

            Assert.Equal((uint)MessageType.Error, RawUaClient.ReadMessageType(replay));
            Assert.Equal((uint)StatusCode.BadIdentityTokenInvalid, RawUaClient.ReadStatusCode(replay));
            Assert.Equal(1, server.App.UserCallbacks);
        }

        [Fact]
        public void RejectedUsernameToken_CallbackFailure_KeepsSecurityChecksFailed()
        {
            using var server = new TestServer();
            server.App.AcceptUsers = false;
            using var client = new RawUaClient(server.Port);
            client.Hello();
            client.Open();
            client.CreateSession();

            var ciphertext = EncryptPassword("secret", client.ServerNonce,
                server.App.ApplicationCertificate!, includeNonceInLength: true);

            var response = client.ActivateUsername("operator", ciphertext, TokenAlgorithm);

            Assert.Equal((uint)MessageType.Error, RawUaClient.ReadMessageType(response));
            Assert.Equal((uint)StatusCode.BadSecurityChecksFailed, RawUaClient.ReadStatusCode(response));
            Assert.Equal(1, server.App.UserCallbacks);
        }

        private static bool TryDecode(byte[]? decrypted, byte[]? nonce, out byte[]? password)
        {
            Assert.NotNull(Decode);

            var args = new object?[] { decrypted, nonce, null };
            bool result = (bool)Decode!.Invoke(null, args)!;
            password = (byte[]?)args[2];
            return result;
        }

        private static byte[] BuildToken(byte[] password, byte[] nonce, bool includeNonceInLength,
            int trailingPaddingSize = TrailingPaddingSize)
        {
            int declared = includeNonceInLength ? password.Length + nonce.Length : password.Length;
            var decrypted = new byte[LengthPrefixSize + password.Length + nonce.Length + trailingPaddingSize];

            BitConverter.GetBytes(declared).CopyTo(decrypted, 0);
            password.CopyTo(decrypted, LengthPrefixSize);
            nonce.CopyTo(decrypted, LengthPrefixSize + password.Length);

            return decrypted;
        }

        private static byte[] EncryptPassword(string password, byte[] nonce,
            X509Certificate2 certificate, bool includeNonceInLength)
        {
            var passwordBytes = Encoding.UTF8.GetBytes(password);
            var padding = UASecurity.UseOaepForSecuritySigPolicyUri(TokenAlgorithm);
            int plainBlockSize = UASecurity.GetPlainBlockSize(certificate, padding);

            int declared = includeNonceInLength ? passwordBytes.Length + nonce.Length : passwordBytes.Length;
            int rawLength = LengthPrefixSize + passwordBytes.Length + nonce.Length;
            int paddingSize = plainBlockSize - rawLength % plainBlockSize;
            var plain = new byte[rawLength + paddingSize];

            BitConverter.GetBytes(declared).CopyTo(plain, 0);
            passwordBytes.CopyTo(plain, LengthPrefixSize);
            nonce.CopyTo(plain, LengthPrefixSize + passwordBytes.Length);

            return UASecurity.Encrypt(new ArraySegment<byte>(plain), certificate, padding);
        }

        private sealed class CountingApplication : Application
        {
            private readonly RSA privateKey;
            private readonly X509Certificate2 certificate;

            public int UserCallbacks { get; private set; }
            public UserIdentityUsernameToken? LastUsernameToken { get; private set; }
            public bool AcceptUsers { get; set; } = true;

            public CountingApplication()
            {
                privateKey = RSA.Create(2048);
                var request = new CertificateRequest("CN=LibUA test server",
                    privateKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                certificate = request.CreateSelfSigned(
                    DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            }

            public override X509Certificate2? ApplicationCertificate => certificate;
            public override RSA? ApplicationPrivateKey => privateKey;

            public override bool SessionValidateClientUser(object session, object userIdentityToken)
            {
                UserCallbacks++;

                if (userIdentityToken is UserIdentityUsernameToken usernameToken)
                {
                    LastUsernameToken = usernameToken;
                    return AcceptUsers;
                }

                return userIdentityToken is UserIdentityAnonymousToken && AcceptUsers;
            }
        }

        private sealed class TestServer : IDisposable
        {
            private readonly Master master;

            public int Port { get; }
            public CountingApplication App { get; }

            public TestServer()
            {
                Port = ReserveFreePort();
                App = new CountingApplication();
                master = new Master(App, Port, 10, 30, 100, NullLogger.Instance);
                master.Start();
            }

            public void Dispose() => master.Stop();
        }

        private static int ReserveFreePort()
        {
            using var listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            return ((IPEndPoint)listener.LocalEndPoint!).Port;
        }
    }
}
