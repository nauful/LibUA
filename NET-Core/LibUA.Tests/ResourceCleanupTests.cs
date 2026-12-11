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
    /// Monitored items are registered in the Application, which is shared by
    /// all connections. The server must remove the items of a connection when
    /// it ends, or when its session is closed with deleteSubscriptions = true.
    /// Otherwise every MonitorNotifyDataChange keeps queueing values into
    /// items that will never be published, and memory grows per reconnect.
    /// </summary>
    public class ResourceCleanupTests
    {
        private const int ClientTimeoutSeconds = 10;
        private const int SessionReleaseTimeoutMs = 10000;

        private static readonly NodeId[] MonitoredNodes =
        [
            new NodeId(UAConst.Server_ServerStatus_StartTime),
            new NodeId(UAConst.Server_ServerStatus_CurrentTime),
            new NodeId(UAConst.Server_ServerStatus_State),
        ];

        [Fact]
        public void Disconnect_WithoutDeletingSubscriptions_RemovesMonitoredItems()
        {
            var app = new CountingApplication();
            int port = ReserveFreePort();
            var master = new Master(app, port, 10, 30, 100, NullLogger.Instance);
            master.Start();

            try
            {
                using var client = CreateConnectedClient(port);
                CreateSubscriptionWithMonitoredItems(client);

                // Disconnect closes the session with deleteSubscriptions = false,
                // so only the connection teardown can remove the items
                client.Disconnect();

                Assert.True(app.SessionReleased.Wait(SessionReleaseTimeoutMs),
                    "The server did not release the session after the client disconnected");
                Assert.Equal(MonitoredNodes.Length, app.AddCount);
                Assert.Equal(app.AddCount, app.RemoveCountAtSessionRelease);
            }
            finally
            {
                master.Stop();
            }
        }

        [Fact]
        public void CloseSession_WithDeleteSubscriptions_RemovesMonitoredItems()
        {
            var app = new CountingApplication();
            int port = ReserveFreePort();
            var master = new Master(app, port, 10, 30, 100, NullLogger.Instance);
            master.Start();

            try
            {
                using var client = CreateConnectedClient(port);
                CreateSubscriptionWithMonitoredItems(client);

                Assert.Equal(StatusCode.Good, client.CloseSession(deleteSubscriptions: true));

                // The server removes the items before it responds, while the
                // connection is still open
                Assert.Equal(MonitoredNodes.Length, app.AddCount);
                Assert.Equal(app.AddCount, app.RemoveCount);
            }
            finally
            {
                master.Stop();
            }
        }

        [Fact]
        public void Disconnect_WhenMonitorRemoveThrows_StillReleasesSession()
        {
            var app = new CountingApplication { ThrowOnMonitorRemove = true };
            int port = ReserveFreePort();
            var master = new Master(app, port, 10, 30, 100, NullLogger.Instance);
            master.Start();

            try
            {
                using (var client = CreateConnectedClient(port))
                {
                    CreateSubscriptionWithMonitoredItems(client);
                    client.Disconnect();
                }

                // An exception escaping the dispatcher thread would end the test host here
                Assert.True(app.SessionReleased.Wait(SessionReleaseTimeoutMs),
                    "The server did not release the session after MonitorRemove threw");
                // Every item is attempted, even when the application throws
                Assert.Equal(MonitoredNodes.Length, app.RemoveCountAtSessionRelease);

                // The server still accepts and serves new connections
                using var nextClient = CreateConnectedClient(port);
            }
            finally
            {
                master.Stop();
            }
        }

        [Fact]
        public void CloseSession_WhenMonitorRemoveThrows_StillReturnsGood()
        {
            var app = new CountingApplication { ThrowOnMonitorRemove = true };
            int port = ReserveFreePort();
            var master = new Master(app, port, 10, 30, 100, NullLogger.Instance);
            master.Start();

            try
            {
                using var client = CreateConnectedClient(port);
                CreateSubscriptionWithMonitoredItems(client);

                // A throwing override must not turn a graceful close into a
                // dropped connection without a CloseSessionResponse
                Assert.Equal(StatusCode.Good, client.CloseSession(deleteSubscriptions: true));
                Assert.Equal(MonitoredNodes.Length, app.RemoveCount);

                using var nextClient = CreateConnectedClient(port);
            }
            finally
            {
                master.Stop();
            }
        }

        [Fact]
        public void CloseSession_RejectsPendingPublishRequests()
        {
            var app = new CountingApplication();
            int port = ReserveFreePort();
            var master = new Master(app, port, 10, 30, 100, NullLogger.Instance);
            master.Start();

            try
            {
                using var client = CreateConnectedClient(port);

                // Publishing disabled keeps the request pending: the server
                // has nothing to publish and cannot answer it yet
                Assert.Equal(StatusCode.Good,
                    client.CreateSubscription(1000, 0, false, 0, out _));
                var pending = PendingPublishHandles(client);
                Assert.NotEmpty(pending);
                uint rejectedHandle = pending.Max();

                Assert.Equal(StatusCode.Good, client.CloseSession(deleteSubscriptions: true));

                // Rejection clears the old handle; the client then issues a
                // fresh PublishRequest, so a newer handle must appear
                Assert.True(SpinWait.SpinUntil(
                        () => PendingPublishHandles(client).Any(handle => handle > rejectedHandle),
                        SessionReleaseTimeoutMs),
                    "The server did not reject the pending PublishRequest");
            }
            finally
            {
                master.Stop();
            }
        }

        private static TestClient CreateConnectedClient(int port)
        {
            var client = new TestClient(IPAddress.Loopback.ToString(), port, ClientTimeoutSeconds);

            Assert.Equal(StatusCode.Good, client.Connect());
            Assert.Equal(StatusCode.Good, client.OpenSecureChannel(MessageSecurityMode.None, SecurityPolicy.None, null));

            var appDesc = new ApplicationDescription(
                "urn:DemoApplication", "http://quantensystems.com/",
                new LocalizedText("en-US", "Resource cleanup test client"), ApplicationType.Client,
                null, null, null);

            Assert.Equal(StatusCode.Good, client.CreateSession(appDesc, "urn:DemoApplication", 120));
            Assert.Equal(StatusCode.Good, client.ActivateSession(new UserIdentityAnonymousToken("0"), ["en"]));

            return client;
        }

        private static void CreateSubscriptionWithMonitoredItems(TestClient client)
        {
            Assert.Equal(StatusCode.Good, client.CreateSubscription(1000, 0, true, 0, out uint subscriptionId));

            var requests = MonitoredNodes
                .Select((nodeId, i) => new MonitoredItemCreateRequest(
                    new ReadValueId(nodeId, NodeAttribute.Value, null, new QualifiedName()),
                    MonitoringMode.Reporting,
                    new MonitoringParameters((uint)(1 + i), 0, null, 100, false)))
                .ToArray();

            Assert.Equal(StatusCode.Good, client.CreateMonitoredItems(subscriptionId, TimestampsToReturn.Both,
                requests, out MonitoredItemCreateResult[] results));
            Assert.All(results, result => Assert.Equal(StatusCode.Good, result.StatusCode));
        }

        // TestClient offers no public way to observe publish requests; the
        // server answering them with BadNoSubscription removes the handle
        private static uint[] PendingPublishHandles(Client client)
        {
            var field = typeof(Client).GetField("publishReqs", BindingFlags.Instance | BindingFlags.NonPublic);
            var requests = (HashSet<uint>)field!.GetValue(client)!;

            try
            {
                return requests.ToArray();
            }
            catch (InvalidOperationException)
            {
                // The receive thread mutated the set while copying; retry
                return [];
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

        private sealed class CountingApplication : Application
        {
            private readonly RSA privateKey = RSA.Create(2048);
            private readonly X509Certificate2 certificate;
            private int addCount;
            private int removeCount;

            public CountingApplication()
            {
                var request = new CertificateRequest("CN=ResourceCleanupTests", privateKey,
                    HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            }

            public int AddCount => Volatile.Read(ref addCount);

            public int RemoveCount => Volatile.Read(ref removeCount);

            public int RemoveCountAtSessionRelease { get; private set; } = -1;

            public bool ThrowOnMonitorRemove { get; init; }

            public ManualResetEventSlim SessionReleased { get; } = new(false);

            // The server needs a certificate and key even without security
            public override X509Certificate2 ApplicationCertificate => certificate;

            public override RSA ApplicationPrivateKey => privateKey;

            public override object SessionCreate(SessionCreationInfo sessionInfo)
            {
                return new object();
            }

            public override bool MonitorAdd(object session, MonitoredItem mi)
            {
                if (!base.MonitorAdd(session, mi))
                {
                    return false;
                }

                Interlocked.Increment(ref addCount);
                return true;
            }

            public override void MonitorRemove(object session, MonitoredItem mi)
            {
                Interlocked.Increment(ref removeCount);
                if (ThrowOnMonitorRemove)
                {
                    throw new InvalidOperationException("MonitorRemove failed in the application");
                }

                base.MonitorRemove(session, mi);
            }

            public override void SessionRelease(object session)
            {
                RemoveCountAtSessionRelease = RemoveCount;
                SessionReleased.Set();
            }
        }
    }
}
