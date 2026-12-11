using System.Diagnostics;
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
        public async Task Stop_DuringSlowRequests_DoesNotCrashOrWaitPerClient()
        {
            const int clientCount = 2;
            int port = ReserveFreePort();
            var app = new BlockingRequestApplication(clientCount);
            var master = new Master(app, port, 10, 30, 100, NullLogger.Instance);
            master.Start();

            var clients = new List<Client>();
            var requests = new List<Task>();
            try
            {
                for (int i = 0; i < clientCount; i++)
                {
                    var client = new Client(IPAddress.Loopback.ToString(), port, 60);
                    clients.Add(client);
                    Assert.Equal(StatusCode.Good, client.Connect());
                    Assert.Equal(StatusCode.Good, client.OpenSecureChannel(MessageSecurityMode.None, SecurityPolicy.None, null));
                    requests.Add(Task.Run(() => client.GetEndpoints(out _, ["en"])));
                }

                Assert.True(app.RequestsEntered.Wait(TimeSpan.FromSeconds(10)),
                    "Requests did not reach the application");

                // Close() cannot interrupt the blocked handlers: it disposes the
                // sockets and stops waiting instead of hanging. A blocked dispatcher
                // costs about 10.4 s. The dispatchers are closed together, so the
                // total stays near that instead of growing per client
                var stopwatch = Stopwatch.StartNew();
                await AssertCompletesAsync(Task.Run(master.Stop), TimeSpan.FromSeconds(30),
                    "Master.Stop() did not return in bounded time");
                Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(15),
                    $"Master.Stop() took {stopwatch.Elapsed.TotalSeconds:F1} s");
                await AssertCompletesAsync(Task.WhenAll(requests), TimeSpan.FromSeconds(10),
                    "Server did not close the connections");
            }
            finally
            {
                // The handlers resume and send their responses on the disposed sockets
                app.ReleaseRequests.Set();
                clients.ForEach(c => c.Dispose());
            }

            Assert.True(app.SessionsReleased.Wait(TimeSpan.FromSeconds(10)),
                "Dispatcher teardown did not run");
        }

        [Fact]
        public async Task SessionCreate_Throws_DoesNotCrashServer()
        {
            int port = ReserveFreePort();
            var master = new Master(new ThrowingSessionApplication(), port, 10, 30, 100, NullLogger.Instance);
            master.Start();

            using var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            client.Connect(IPAddress.Loopback, port);
            client.ReceiveTimeout = 10000;

            // The dispatcher logs the exception and closes the connection
            Assert.Equal(0, client.Receive(new byte[16]));

            await AssertCompletesAsync(Task.Run(master.Stop), TimeSpan.FromSeconds(30),
                "Master.Stop() did not return in bounded time");
        }

        [Fact]
        public async Task Stop_WhenClientSlotIsFreedDuringStop_DoesNotCrash()
        {
            // The slot must be freed in a window of up to 100 ms: repeat to make that likely
            for (int i = 0; i < 10; i++)
            {
                int port = ReserveFreePort();
                var app = new SlowReleaseApplication();

                // With its only client slot taken, the listener thread polls for a free one
                var master = new Master(app, port, 10, 30, 1, NullLogger.Instance);
                master.Start();

                using (var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
                {
                    client.Connect(IPAddress.Loopback, port);
                }

                // The dispatcher of the closed connection keeps the slot until SessionRelease returns
                Assert.True(app.ReleaseEntered.Wait(TimeSpan.FromSeconds(10)),
                    "The server did not end the connection");

                // Free the slot once Stop() has started: the listener thread must not
                // accept on the socket Stop() disposes
                var stopTask = Task.Run(master.Stop);
                await Task.Delay(20);
                app.AllowRelease.Set();

                await AssertCompletesAsync(stopTask, TimeSpan.FromSeconds(30),
                    "Master.Stop() did not return in bounded time");
            }
        }

        [Fact]
        public async Task Stop_FromDispatcherCallback_DoesNotThrow()
        {
            int port = ReserveFreePort();
            var app = new StopCallingApplication();
            var master = new Master(app, port, 10, 30, 100, NullLogger.Instance);
            app.Master = master;
            master.Start();

            using var client = new Client(IPAddress.Loopback.ToString(), port, 60);
            Assert.Equal(StatusCode.Good, client.Connect());
            Assert.Equal(StatusCode.Good, client.OpenSecureChannel(MessageSecurityMode.None, SecurityPolicy.None, null));

            // Stop() runs on the dispatcher thread and must not join itself
            await AssertCompletesAsync(Task.Run(() => client.GetEndpoints(out _, ["en"])),
                TimeSpan.FromSeconds(30), "Stop() from a dispatcher callback did not return");

            await AssertCompletesAsync(Task.Run(master.Stop), TimeSpan.FromSeconds(30),
                "A second Stop() did not return in bounded time");
        }

        [Fact]
        public async Task Stop_ThenStart_AcceptsNewClient()
        {
            int port = ReserveFreePort();
            var master = new Master(new Application(), port, 10, 30, 100, NullLogger.Instance);
            master.Start();
            master.Stop();

            // A pending accept callback from the first listener must not
            // corrupt the events, semaphore, or dispatcher list of this one
            master.Start();

            using var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            client.Connect(IPAddress.Loopback, port);
            await Task.Delay(ConnectSettleMs);

            await AssertCompletesAsync(Task.Run(master.Stop), TimeSpan.FromSeconds(30),
                "Master.Stop() did not return in bounded time");
        }

        private static async Task AssertCompletesAsync(Task task, TimeSpan timeout, string message)
        {
            Assert.True(await Task.WhenAny(task, Task.Delay(timeout)) == task, message);
            await task;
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
            public readonly CountdownEvent RequestsEntered;
            public readonly ManualResetEventSlim ReleaseRequests = new(false);
            public readonly CountdownEvent SessionsReleased;

            private readonly RSA privateKey = RSA.Create(2048);
            private readonly X509Certificate2 certificate;

            public BlockingRequestApplication(int clientCount)
            {
                RequestsEntered = new CountdownEvent(clientCount);
                SessionsReleased = new CountdownEvent(clientCount);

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
                SessionsReleased.Signal();
            }

            public override IList<EndpointDescription> GetEndpointDescriptions(string endpointUrlHint)
            {
                RequestsEntered.Signal();

                // Bounded so a failed test cannot leave the dispatcher blocked
                ReleaseRequests.Wait(TimeSpan.FromSeconds(60));

                return base.GetEndpointDescriptions(endpointUrlHint);
            }
        }

        private sealed class SlowReleaseApplication : Application
        {
            public readonly ManualResetEventSlim ReleaseEntered = new(false);
            public readonly ManualResetEventSlim AllowRelease = new(false);

            // SessionRelease is only called for a non-null session
            public override object SessionCreate(SessionCreationInfo sessionInfo)
            {
                return new object();
            }

            public override void SessionRelease(object session)
            {
                ReleaseEntered.Set();

                // Bounded so a failed test cannot leave the dispatcher blocked
                AllowRelease.Wait(TimeSpan.FromSeconds(30));
            }
        }

        private sealed class ThrowingSessionApplication : Application
        {
            public override object SessionCreate(SessionCreationInfo sessionInfo)
            {
                throw new InvalidOperationException("Session rejected");
            }
        }

        private sealed class StopCallingApplication : Application
        {
            public Master Master { get; set; } = null!;

            private readonly RSA privateKey = RSA.Create(2048);
            private readonly X509Certificate2 certificate;

            public StopCallingApplication()
            {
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

            public override object SessionCreate(SessionCreationInfo sessionInfo)
            {
                return new object();
            }

            public override IList<EndpointDescription> GetEndpointDescriptions(string endpointUrlHint)
            {
                Master.Stop();
                return base.GetEndpointDescriptions(endpointUrlHint);
            }
        }
    }
}