using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using LibUA.Server;

namespace LibUA.Tests
{
    /// <summary>
    /// Self-signed RSA 2048 application certificate for channel tests.
    /// </summary>
    internal sealed class TestCertificateApplication : Application
    {
        private readonly RSA privateKey;
        private readonly X509Certificate2 certificate;

        public TestCertificateApplication()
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
}
