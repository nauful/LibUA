using System.Net;
using System.Net.Sockets;
using LibUA.Core;
using LibUA.Server;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging.Abstractions;

namespace LibUA.Tests
{
    /// <summary>
    /// The security mode is a wire enum: an invalid value or a mode that
    /// contradicts the security policy must be rejected at Open. Otherwise
    /// a secure policy can be negotiated and then bypassed with plaintext.
    /// </summary>
    [Collection("RawSockets")]
    public class SecurityModeTests
    {
        private const int ReceiveTimeoutMs = 5000;

        [Theory]
        [InlineData((uint)MessageSecurityMode.Sign)]
        [InlineData((uint)MessageSecurityMode.Invalid)]
        public void Open_WithModeInconsistentWithNonePolicy_IsRejected(uint mode)
        {
            AssertRejected(mode);
        }

        [Fact]
        public void Open_WithNoneModeAndNonePolicy_IsAccepted()
        {
            var (socket, master) = ConnectAndOpen((uint)MessageSecurityMode.None);
            try
            {
                var response = ReceiveFrame(socket);
                Assert.NotNull(response);
                Assert.True(ReadMessageType(response!) == (uint)MessageType.Open,
                    $"type {ReadMessageType(response!):X} status {BitConverter.ToUInt32(response!, 8):X} length {response!.Length}");
            }
            finally
            {
                socket.Dispose();
                master.Stop();
            }
        }

        private static void AssertRejected(uint mode)
        {
            var (socket, master) = ConnectAndOpen(mode);
            try
            {
                var response = ReceiveFrame(socket);

                // Either an ERR frame or a closed socket; never an Open response
                if (response != null)
                {
                    Assert.Equal((uint)MessageType.Error, ReadMessageType(response));
                }
            }
            finally
            {
                socket.Dispose();
                master.Stop();
            }
        }

        private static (Socket Socket, Master Master) ConnectAndOpen(uint mode)
        {
            int port = ReserveFreePort();
            var master = new Master(new CertificateApplication(), port, 10, 30, 100, NullLogger.Instance);
            master.Start();

            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            socket.Connect(IPAddress.Loopback, port);
            socket.ReceiveTimeout = ReceiveTimeoutMs;

            socket.Send(BuildHello());
            var ack = ReceiveFrame(socket);
            Assert.NotNull(ack);
            Assert.Equal((uint)MessageType.Acknowledge, ReadMessageType(ack!));

            socket.Send(BuildOpen(mode));
            return (socket, master);
        }

        private static byte[] BuildHello()
        {
            using var buffer = new MemoryBuffer(64);
            buffer.Encode((uint)MessageType.Hello | ((uint)'F' << 24));
            buffer.Encode((UInt32)0);
            buffer.Encode((UInt32)0);
            buffer.Encode((UInt32)65536);
            buffer.Encode((UInt32)65536);
            buffer.Encode((UInt32)(1 << 20));
            buffer.Encode((UInt32)0);
            buffer.EncodeUAString("urn:libua:test");

            uint end = (uint)buffer.Position;
            buffer.Position = 4;
            buffer.Encode(end);
            buffer.Position = (int)end;

            var frame = new byte[buffer.Position];
            Array.Copy(buffer.Buffer, frame, frame.Length);
            return frame;
        }

        private static byte[]? ReceiveFrame(Socket socket)
        {
            var header = new byte[8];
            int read = 0;

            try
            {
                while (read < header.Length)
                {
                    int n = socket.Receive(header, read, header.Length - read, SocketFlags.None);
                    if (n == 0)
                    {
                        return null;
                    }
                    read += n;
                }
            }
            catch (SocketException)
            {
                return null;
            }

            uint size = (uint)(header[4] | (header[5] << 8) | (header[6] << 16) | (header[7] << 24));
            var frame = new byte[size];
            Array.Copy(header, frame, header.Length);
            read = header.Length;

            while (read < frame.Length)
            {
                int n = socket.Receive(frame, read, frame.Length - read, SocketFlags.None);
                if (n == 0)
                {
                    return null;
                }
                read += n;
            }

            return frame;
        }

        private static uint ReadMessageType(byte[] frame)
        {
            return (uint)(frame[0] | (frame[1] << 8) | (frame[2] << 16));
        }

        private static byte[] BuildOpen(uint securityMode)
        {
            using var buffer = new MemoryBuffer(256);
            buffer.Encode((uint)MessageType.Open | ((uint)'F' << 24));
            buffer.Encode((UInt32)0);
            buffer.Encode((UInt32)0);
            buffer.EncodeUAString(Types.SLSecurityPolicyUris[(int)SecurityPolicy.None]);
            buffer.EncodeUAByteString(null);
            buffer.EncodeUAByteString(null);
            buffer.Encode((UInt32)1);
            buffer.Encode((UInt32)1);
            buffer.Encode(new NodeId((uint)RequestCode.OpenSecureChannelRequest));

            var header = new RequestHeader
            {
                AuthToken = NodeId.Zero,
                Timestamp = DateTime.UtcNow,
                RequestHandle = 1,
            };
            buffer.Encode(header);

            // ClientProtocolVersion, then the request body
            buffer.Encode((UInt32)0);
            buffer.Encode((UInt32)SecurityTokenRequestType.Issue);
            buffer.Encode(securityMode);
            buffer.EncodeUAByteString(null);
            buffer.Encode((UInt32)600000);

            uint end = (uint)buffer.Position;
            buffer.Position = 4;
            buffer.Encode(end);
            buffer.Position = (int)end;

            var frame = new byte[buffer.Position];
            Array.Copy(buffer.Buffer, frame, frame.Length);
            return frame;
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
