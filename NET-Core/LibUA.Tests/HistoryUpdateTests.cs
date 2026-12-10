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
    /// Regression test for the server decoding HistoryUpdate values:
    /// every DataValue of an UpdateDataDetails used to be written to the
    /// index of the update instead of its own index, so the application
    /// received at most one non-null value.
    /// </summary>
    public class HistoryUpdateTests
    {
        [Fact]
        public void HistoryUpdate_WithSeveralValues_ApplicationReceivesAllInOrder()
        {
            int port = ReserveFreePort();
            var app = new HistoryUpdateCaptureApplication();
            var master = new Master(app, port, 10, 30, 100, NullLogger.Instance);
            master.Start();

            var client = new TestClient("localhost", port, 10);
            try
            {
                Assert.Equal(StatusCode.Good, client.Connect());
                Assert.Equal(StatusCode.Good, client.OpenSecureChannel(MessageSecurityMode.None, SecurityPolicy.None, null));

                var appDesc = new ApplicationDescription(
                    "urn:DemoApplication", "http://quantensystems.com/",
                    new LocalizedText("en-US", "QuantenSystems history update test client"), ApplicationType.Client,
                    null, null, null);

                Assert.Equal(StatusCode.Good, client.CreateSession(appDesc, "urn:DemoApplication", 120));
                Assert.Equal(StatusCode.Good, client.ActivateSession(new UserIdentityAnonymousToken("0"), ["en"]));

                var timestamp = new DateTime(2015, 12, 1, 0, 0, 0, DateTimeKind.Utc);
                var result = client.HistoryUpdate(
                    [
                        new(new NodeId(2, 1), PerformUpdateType.Replace,
                        [
                            new(1.5, StatusCode.Good, timestamp),
                            new(2.5, StatusCode.Good, timestamp.AddHours(1)),
                            new(3.5, StatusCode.Good, timestamp.AddHours(2)),
                        ])
                    ], out uint[] respStatuses);

                Assert.Equal(StatusCode.Good, result);
                Assert.Equal(new[] { (uint)StatusCode.Good }, respStatuses);

                var updates = app.ReceivedUpdates;
                Assert.NotNull(updates);
                var update = Assert.Single(updates);
                Assert.Equal(new NodeId(2, 1), update.NodeId);
                Assert.Equal(PerformUpdateType.Replace, update.PerformUpdate);
                Assert.Equal(new object?[] { 1.5, 2.5, 3.5 }, update.Value.Select(dv => dv?.Value));
            }
            finally
            {
                client.Disconnect();
                client.Dispose();
                master.Stop();
            }
        }

        private static int ReserveFreePort()
        {
            var probe = new TcpListener(IPAddress.Loopback, 0);
            probe.Start();
            int port = ((IPEndPoint)probe.LocalEndpoint).Port;
            probe.Stop();
            return port;
        }

        private sealed class HistoryUpdateCaptureApplication : Application
        {
            private readonly RSA privateKey;
            private readonly X509Certificate2 certificate;
            private HistoryUpdateData[]? receivedUpdates;

            public HistoryUpdateCaptureApplication()
            {
                // The server asks for a certificate and key even on a channel
                // without security, so generate a throwaway pair
                privateKey = RSA.Create(2048);
                var request = new CertificateRequest("CN=History update test server", privateKey,
                    HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            }

            public override X509Certificate2 ApplicationCertificate
            {
                get { return certificate; }
            }

            public override RSA ApplicationPrivateKey
            {
                get { return privateKey; }
            }

            // Written on the server dispatcher thread, read by the test thread
            public HistoryUpdateData[]? ReceivedUpdates
            {
                get { return Volatile.Read(ref receivedUpdates); }
            }

            public override uint[] HandleHistoryUpdateRequest(object session, HistoryUpdateData[] updates)
            {
                Volatile.Write(ref receivedUpdates, updates);
                return updates.Select(_ => (uint)StatusCode.Good).ToArray();
            }
        }
    }
}
