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
    /// Regression tests for issue #259: closing a server with a connected
    /// client used to throw ObjectDisposedException in
    /// NetDispatcherBase.ThreadTarget(). Close() disposed the socket before
    /// thread.Join(), racing with the dispatcher thread's own teardown.
    ///
    /// An unhandled exception on the dispatcher thread terminates the whole
    /// test host process, so "the test completes at all" is the pass signal.
    /// </summary>
    public class ServerCloseTests
    {
        // Time for the dispatcher thread to accept the connection and enter
        // its Socket.Select loop
        private const int ConnectSettleMs = 500;

        [Fact]
        public void Stop_WithIdleConnectedClient_DoesNotCrash()
        {
            int port = ReserveFreePort();
            var master = new Master(new Application(), port, 10, 30, 100, NullLogger.Instance);
            master.Start();

            using var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            client.Connect(IPAddress.Loopback, port);

            Thread.Sleep(ConnectSettleMs);

            // The dispatcher owns its socket teardown; Close() must only
            // signal and join the thread
            master.Stop();
        }

        [Fact]
        public void Stop_WithMultipleConnectedClients_IsBounded()
        {
            int port = ReserveFreePort();
            var master = new Master(new Application(), port, 10, 30, 100, NullLogger.Instance);
            master.Start();

            var clients = new List<Socket>();
            for (int i = 0; i < 5; i++)
            {
                var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                client.Connect(IPAddress.Loopback, port);
                clients.Add(client);
            }

            Thread.Sleep(ConnectSettleMs);

            // Run Stop() on a task so a hung join becomes a test failure
            // instead of an indefinite hang
            var stopTask = Task.Run(master.Stop);
            Assert.True(stopTask.Wait(TimeSpan.FromSeconds(30)),
                "Master.Stop() did not return in bounded time");

            clients.ForEach(c => c.Dispose());
        }

        [Fact]
        public void Stop_DuringSlowRequest_DoesNotCrash()
        {
            int port = ReserveFreePort();
            var app = new BlockingRequestApplication();
            var master = new Master(app, port, 10, 30, 100, NullLogger.Instance);
            master.Start();

            using var client = new Client(IPAddress.Loopback.ToString(), port, 60);
            Assert.Equal(StatusCode.Good, client.Connect());
            Assert.Equal(StatusCode.Good, client.OpenSecureChannel(MessageSecurityMode.None, SecurityPolicy.None, null));

            var request = Task.Run(() => client.GetEndpoints(out _, ["en"]));
            Assert.True(app.RequestEntered.Wait(TimeSpan.FromSeconds(10)),
                "Request did not reach the application");

            try
            {
                // Close() cannot interrupt the blocked handler: it disposes the
                // socket and stops waiting instead of hanging
                var stopTask = Task.Run(master.Stop);
                Assert.True(stopTask.Wait(TimeSpan.FromSeconds(30)),
                    "Master.Stop() did not return in bounded time");
                Assert.True(request.Wait(TimeSpan.FromSeconds(10)),
                    "Server did not close the connection");
            }
            finally
            {
                // The handler resumes and sends its response on the disposed socket
                app.ReleaseRequest.Set();
            }

            Assert.True(app.SessionReleased.Wait(TimeSpan.FromSeconds(10)),
                "Dispatcher teardown did not run");
        }

        [Fact]
        public void SessionCreate_Throws_DoesNotCrashServer()
        {
            int port = ReserveFreePort();
            var master = new Master(new ThrowingSessionApplication(), port, 10, 30, 100, NullLogger.Instance);
            master.Start();

            using var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            client.Connect(IPAddress.Loopback, port);
            client.ReceiveTimeout = 10000;

            // The dispatcher logs the exception and closes the connection
            Assert.Equal(0, client.Receive(new byte[16]));

            var stopTask = Task.Run(master.Stop);
            Assert.True(stopTask.Wait(TimeSpan.FromSeconds(30)),
                "Master.Stop() did not return in bounded time");
        }

        private static int ReserveFreePort()
        {
            var probe = new TcpListener(IPAddress.Loopback, 0);
            probe.Start();
            int port = ((IPEndPoint)probe.LocalEndpoint).Port;
            probe.Stop();
            return port;
        }

        private sealed class BlockingRequestApplication : Application
        {
            public readonly ManualResetEventSlim RequestEntered = new(false);
            public readonly ManualResetEventSlim ReleaseRequest = new(false);
            public readonly ManualResetEventSlim SessionReleased = new(false);

            private readonly RSA privateKey = RSA.Create(2048);
            private readonly X509Certificate2 certificate;

            public BlockingRequestApplication()
            {
                // The server requires a certificate to open any secure channel,
                // including one with security policy None
                certificate = new CertificateRequest("CN=ServerCloseTests", privateKey,
                    HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
                    .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            }

            public override X509Certificate2 ApplicationCertificate
            {
                get { return certificate; }
            }

            public override RSA ApplicationPrivateKey
            {
                get { return privateKey; }
            }

            // SessionRelease is only called for a non-null session
            public override object SessionCreate(SessionCreationInfo sessionInfo)
            {
                return new object();
            }

            public override void SessionRelease(object session)
            {
                SessionReleased.Set();
            }

            public override IList<EndpointDescription> GetEndpointDescriptions(string endpointUrlHint)
            {
                RequestEntered.Set();

                // Bounded so a failed test cannot leave the dispatcher blocked
                ReleaseRequest.Wait(TimeSpan.FromSeconds(60));

                return base.GetEndpointDescriptions(endpointUrlHint);
            }
        }

        private sealed class ThrowingSessionApplication : Application
        {
            public override object SessionCreate(SessionCreationInfo sessionInfo)
            {
                throw new InvalidOperationException("Session rejected");
            }
        }
    }
}