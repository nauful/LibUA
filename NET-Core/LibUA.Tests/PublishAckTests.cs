using System.Collections;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using LibUA.Core;
using LibUA.Server;
using Microsoft.Extensions.Logging.Abstractions;

namespace LibUA.Tests
{
    /// <summary>
    /// Publish acknowledgements arrive before any subscription exists. The
    /// dispatcher must drop acks for subscriptions it does not own, otherwise
    /// a client can grow the acknowledgement map without bound.
    /// </summary>
    [Collection("RawSockets")]
    public class PublishAckTests
    {
        private const int RequestCount = 100;
        private const int AcksPerRequest = 100;
        private const int SettleMs = 1500;

        [Fact]
        public void AcksForUnknownSubscriptions_AreNotStored()
        {
            using var server = new TestServer();
            using var client = new RawUaClient(server.Port);

            client.Hello();
            client.Open();
            client.CreateSession();
            client.ActivateAnonymous();

            for (int request = 0; request < RequestCount; request++)
            {
                var ids = new uint[AcksPerRequest];
                for (int ack = 0; ack < ids.Length; ack++)
                {
                    ids[ack] = (uint)(request * AcksPerRequest + ack + 1);
                }

                client.SendPublishWithAcks(ids);
            }

            Thread.Sleep(SettleMs);

            Assert.Equal(0, server.AckSubscriptionCount);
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

            public int AckSubscriptionCount
            {
                get
                {
                    var dispatchersField = typeof(Master).GetField("dispatchers", BindingFlags.NonPublic | BindingFlags.Instance);
                    var dispatchers = (IEnumerable)dispatchersField!.GetValue(master)!;

                    int count = 0;
                    foreach (var dispatcher in dispatchers)
                    {
                        count += PendingAckCount(dispatcher);
                    }

                    return count;
                }
            }

            public void Dispose() => master.Stop();

            private static int PendingAckCount(object dispatcher)
            {
                for (var type = dispatcher.GetType(); type != null; type = type.BaseType)
                {
                    var field = type.GetField("pendingSubscriptionAcknowledgements",
                        BindingFlags.NonPublic | BindingFlags.Instance);
                    if (field != null)
                    {
                        var map = (IDictionary)field.GetValue(dispatcher)!;
                        return map.Count;
                    }
                }

                return 0;
            }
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
