using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using LibUA.Core;
using LibUA.Server;
using Microsoft.Extensions.Logging.Abstractions;

namespace LibUA.Tests
{
    /// <summary>
    /// Legacy parity for X.509 identity token validation: the token must prove
    /// possession of its private key before application user validation runs.
    /// </summary>
    [Collection("RawSockets")]
    public class X509TokenTests
    {
        private const string TokenAlgorithm = Types.SignatureAlgorithmSha256;

        [Fact]
        public void VerifyCertificate_RejectsExpiredCertificate()
        {
            using var rsa = new RSACryptoServiceProvider(2048);
            using var certificate = CreateCertificate(rsa, "expired",
                DateTimeOffset.UtcNow.AddDays(-10), DateTimeOffset.UtcNow.AddDays(-1));

            Assert.False(UASecurity.VerifyCertificate(certificate));
        }

        [Fact]
        public void VerifyCertificate_RejectsSmallKey()
        {
            using var rsa = new RSACryptoServiceProvider(1024);
            using var certificate = CreateCertificate(rsa, "small",
                DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

            Assert.False(UASecurity.VerifyCertificate(certificate));
        }

        [Fact]
        public void VerifyCertificate_AcceptsCurrentRsa2048Certificate()
        {
            using var rsa = new RSACryptoServiceProvider(2048);
            using var certificate = CreateCertificate(rsa, "valid",
                DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

            Assert.True(UASecurity.VerifyCertificate(certificate));
        }

        [Fact]
        public void MissingSignature_IsRejectedBeforeCallback()
        {
            using var server = new TestServer();
            using var client = Connect(server);
            using var identityKey = new RSACryptoServiceProvider(2048);
            using var identityCertificate = CreateCertificate(identityKey, "user",
                DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            server.App.AllowedCertificate = identityCertificate.Export(X509ContentType.Cert);

            var response = client.ActivateSession(identityCertificate, null, null);

            AssertError(response, StatusCode.BadUserSignatureInvalid);
            Assert.Equal(0, server.App.UserCallbacks);
        }

        [Fact]
        public void EmptySignature_IsRejectedBeforeCallback()
        {
            using var server = new TestServer();
            using var client = Connect(server);
            using var identityKey = new RSACryptoServiceProvider(2048);
            using var identityCertificate = CreateCertificate(identityKey, "user",
                DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            server.App.AllowedCertificate = identityCertificate.Export(X509ContentType.Cert);

            var response = client.ActivateSession(identityCertificate, TokenAlgorithm, Array.Empty<byte>());

            AssertError(response, StatusCode.BadUserSignatureInvalid);
            Assert.Equal(0, server.App.UserCallbacks);
        }

        [Fact]
        public void BogusSignature_IsRejectedBeforeCallback()
        {
            using var server = new TestServer();
            using var client = Connect(server);
            using var identityKey = new RSACryptoServiceProvider(2048);
            using var identityCertificate = CreateCertificate(identityKey, "user",
                DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            server.App.AllowedCertificate = identityCertificate.Export(X509ContentType.Cert);

            var response = client.ActivateSession(identityCertificate, TokenAlgorithm, new byte[256]);

            AssertError(response, StatusCode.BadUserSignatureInvalid);
            Assert.Equal(0, server.App.UserCallbacks);
        }

        [Fact]
        public void ValidSignature_IsAccepted()
        {
            using var server = new TestServer();
            using var client = Connect(server);
            using var identityKey = new RSACryptoServiceProvider(2048);
            using var identityCertificate = CreateCertificate(identityKey, "user",
                DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            server.App.AllowedCertificate = identityCertificate.Export(X509ContentType.Cert);
            var signature = SignChallenge(server, client, identityKey);

            var response = client.ActivateSession(identityCertificate, TokenAlgorithm, signature);

            Assert.Equal((uint)MessageType.Message, RawUaClient.ReadMessageType(response));
            Assert.Equal(1, server.App.UserCallbacks);
            Assert.Equal(server.App.AllowedCertificate, server.App.LastToken?.CertificateData);
        }

        [Fact]
        public void OtherCertificate_WithValidSignature_IsRejectedByCallback()
        {
            using var server = new TestServer();
            using var client = Connect(server);
            using var allowedKey = new RSACryptoServiceProvider(2048);
            using var allowedCertificate = CreateCertificate(allowedKey, "allowed",
                DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            using var otherKey = new RSACryptoServiceProvider(2048);
            using var otherCertificate = CreateCertificate(otherKey, "other",
                DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            server.App.AllowedCertificate = allowedCertificate.Export(X509ContentType.Cert);
            var signature = SignChallenge(server, client, otherKey);

            var response = client.ActivateSession(otherCertificate, TokenAlgorithm, signature);

            AssertError(response, StatusCode.BadSecurityChecksFailed);
            Assert.Equal(1, server.App.UserCallbacks);
            Assert.Equal(otherCertificate.Export(X509ContentType.Cert), server.App.LastToken?.CertificateData);
        }

        [Fact]
        public void ExpiredCertificate_IsRejectedBeforeCallback()
        {
            using var server = new TestServer();
            using var client = Connect(server);
            using var identityKey = new RSACryptoServiceProvider(2048);
            using var identityCertificate = CreateCertificate(identityKey, "expired",
                DateTimeOffset.UtcNow.AddDays(-10), DateTimeOffset.UtcNow.AddDays(-1));

            var response = client.ActivateSession(identityCertificate, null, null);

            AssertError(response, StatusCode.BadCertificateInvalid);
            Assert.Equal(0, server.App.UserCallbacks);
        }

        private static byte[] SignChallenge(TestServer server, RawUaClient client,
            RSACryptoServiceProvider key)
        {
            var cert = server.App.ApplicationCertificate.Export(X509ContentType.Cert);
            var challenge = new byte[cert.Length + client.ServerNonce.Length];
            Array.Copy(cert, challenge, cert.Length);
            Array.Copy(client.ServerNonce, 0, challenge, cert.Length, client.ServerNonce.Length);
            return UASecurity.Sign(new ArraySegment<byte>(challenge), key, SecurityPolicy.Basic256Sha256);
        }

        private static RawUaClient Connect(TestServer server)
        {
            var client = new RawUaClient(server.Port);
            client.Hello();
            client.Open();
            client.CreateSession();
            return client;
        }

        private static void AssertError(byte[] response, StatusCode expected)
        {
            Assert.Equal((uint)MessageType.Error, RawUaClient.ReadMessageType(response));
            Assert.Equal((uint)expected, RawUaClient.ReadStatusCode(response));
        }

        private static X509Certificate2 CreateCertificate(RSACryptoServiceProvider key, string name,
            DateTimeOffset notBefore, DateTimeOffset notAfter)
        {
            var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1);
            return request.CreateSelfSigned(notBefore, notAfter);
        }

        private sealed class CountingApplication : Application
        {
            private readonly RSACryptoServiceProvider privateKey;
            private readonly X509Certificate2 certificate;

            public int UserCallbacks { get; private set; }
            public byte[]? AllowedCertificate { get; set; }
            public UserIdentityX509IdentityToken? LastToken { get; private set; }

            public CountingApplication()
            {
                privateKey = new RSACryptoServiceProvider(2048);
                certificate = CreateCertificate(privateKey, "LibUA test server",
                    DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            }

            public override X509Certificate2 ApplicationCertificate => certificate;
            public override RSACryptoServiceProvider ApplicationPrivateKey => privateKey;

            public override bool SessionValidateClientUser(object session, object userIdentityToken)
            {
                UserCallbacks++;

                if (userIdentityToken is UserIdentityX509IdentityToken x509Token)
                {
                    LastToken = x509Token;
                    return AllowedCertificate == null || x509Token.CertificateData.SequenceEqual(AllowedCertificate);
                }

                return false;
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
