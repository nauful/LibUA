using System.Net;
using System.Net.Sockets;
using LibUA.Core;
using LibUA.Server;
using Microsoft.Extensions.Logging.Abstractions;

namespace LibUA.Tests
{
    /// <summary>
    /// ActivateSession needs the auth token issued by CreateSession. Without
    /// that guard the dispatcher reaches Established with a null token and
    /// every later request-header token check is skipped.
    /// </summary>
    [Collection("RawSockets")]
    public class SessionActivationTests
    {
        [Fact]
        public void ActivateSession_WithoutCreateSession_IsRejected()
        {
            using var server = new TestServer();
            using var client = new RawUaClient(server.Port);

            client.Hello();
            client.Open();

            var response = client.ActivateAnonymous();

            Assert.Equal((uint)MessageType.Error, RawUaClient.ReadMessageType(response));
        }

        [Fact]
        public void ActivateSession_AfterCreateSession_IsAccepted()
        {
            using var server = new TestServer();
            using var client = new RawUaClient(server.Port);

            client.Hello();
            client.Open();
            client.CreateSession();

            var response = client.ActivateAnonymous();

            Assert.True(RawUaClient.ReadMessageType(response) == (uint)MessageType.Message,
                $"type {RawUaClient.ReadMessageType(response):X} status {RawUaClient.ReadStatusCode(response):X}");
        }

        private sealed class TestServer : IDisposable
        {
            private readonly Master master;

            public int Port { get; }

            public TestServer()
            {
                Port = ReserveFreePort();
                master = new Master(new TestCertificateApplication(), Port, 10, 30, 100, NullLogger.Instance);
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
