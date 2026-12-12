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
    /// A channel certificate must at least be current and use a sound RSA
    /// key. An X.509 identity token must not be accepted over plaintext and
    /// must carry a signature proving possession of its private key.
    /// </summary>
    [Collection("RawSockets")]
    public class X509TokenTests
    {
        [Fact]
        public void VerifyCertificate_RejectsExpiredCertificate()
        {
            using var rsa = RSA.Create(2048);
            var request = new CertificateRequest("CN=expired", rsa, HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1);
            using var certificate = request.CreateSelfSigned(
                DateTimeOffset.UtcNow.AddDays(-10), DateTimeOffset.UtcNow.AddDays(-1));

            Assert.False(UASecurity.VerifyCertificate(certificate));
        }

        [Fact]
        public void VerifyCertificate_RejectsSmallKey()
        {
            using var rsa = RSA.Create(1024);
            var request = new CertificateRequest("CN=small", rsa, HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1);
            using var certificate = request.CreateSelfSigned(
                DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

            Assert.False(UASecurity.VerifyCertificate(certificate));
        }

        [Fact]
        public void VerifyCertificate_AcceptsCurrentRsa2048Certificate()
        {
            using var rsa = RSA.Create(2048);
            var request = new CertificateRequest("CN=valid", rsa, HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1);
            using var certificate = request.CreateSelfSigned(
                DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

            Assert.True(UASecurity.VerifyCertificate(certificate));
        }

        [Fact]
        public void ActivateSession_X509TokenWithoutSignature_IsRejected()
        {
            using var server = new TestServer();
            using var client = new RawUaClient(server.Port);

            client.Hello();
            client.Open();
            client.CreateSession();

            using var identityKey = RSA.Create(2048);
            var request = new CertificateRequest("CN=user", identityKey, HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1);
            using var identityCertificate = request.CreateSelfSigned(
                DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

            var response = client.ActivateSession(identityCertificate, includeSignature: false);

            // The token is refused at the message layer, before application
            // user validation can turn it into a successful session
            Assert.Equal((uint)MessageType.Error, RawUaClient.ReadMessageType(response));
        }

        private sealed class TestServer : IDisposable
        {
            private readonly Master master;

            public int Port { get; }

            public TestServer()
            {
                Port = ReserveFreePort();
                master = new Master(new CertificateApplication(), Port, 10, 30, 100, NullLogger.Instance);
                master.Start();
            }

            public void Dispose() => master.Stop();
        }

        private sealed class CertificateApplication : Application
        {
            private readonly RSA privateKey;
            private readonly X509Certificate2 certificate;

            public CertificateApplication()
            {
                privateKey = RSA.Create(2048);
                var request = new CertificateRequest("CN=LibUA test server",
                    privateKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                certificate = request.CreateSelfSigned(
                    DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            }

            public override X509Certificate2? ApplicationCertificate => certificate;

            public override RSA? ApplicationPrivateKey => privateKey;
        }

        private static int ReserveFreePort()
        {
            using var listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            return ((IPEndPoint)listener.LocalEndPoint!).Port;
        }
    }
}
