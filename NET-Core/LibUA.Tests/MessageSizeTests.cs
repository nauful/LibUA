using System.Net;
using System.Net.Sockets;
using LibUA.Core;
using LibUA.Server;
using Microsoft.Extensions.Logging.Abstractions;

namespace LibUA.Tests
{
    /// <summary>
    /// Wire lengths are attacker controlled. A 4-byte length claiming
    /// megabytes must be rejected before it drives an allocation.
    /// </summary>
    public class MessageSizeTests
    {
        private const int ConnectTimeoutMs = 5000;
        private const int ReceiveTimeoutMs = 5000;
        private const int AllocationSlackBytes = 64 * 1024;

        [Fact]
        public void DecodeUAString_HugeLength_DoesNotAllocate()
        {
            // 0x00FFFFFF little-endian: claims 16 MB, no payload follows
            using var buffer = new MemoryBuffer(new byte[] { 0xFF, 0xFF, 0xFF, 0x00 });

            long before = GC.GetAllocatedBytesForCurrentThread();
            Assert.False(buffer.DecodeUAString(out string? _));

            long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
            Assert.True(allocated < AllocationSlackBytes, $"Allocated {allocated} bytes");
        }

        [Fact]
        public void DecodeUAByteString_LengthAboveIntMax_ReturnsFalse()
        {
            // 0x80000000 wraps negative when cast to int
            using var buffer = new MemoryBuffer(new byte[] { 0x00, 0x00, 0x00, 0x80 });
            Assert.False(buffer.DecodeUAByteString(out _));
        }

        [Fact]
        public void DecodeUAStringArray_TruncatedElement_ReturnsFalse()
        {
            // Count 2, then a single 1-byte string with no payload
            using var buffer = new MemoryBuffer(new byte[]
            {
                0x02, 0x00, 0x00, 0x00,
                0x01, 0x00, 0x00, 0x00,
            });

            Assert.False(buffer.DecodeUAString(out string[] _));
        }

        [Fact]
        public void Hello_WithHugeEndpointLength_ServerSurvives()
        {
            int port = ReserveFreePort();
            var master = new Master(new Application(), port, 10, 30, 100, NullLogger.Instance);
            master.Start();

            try
            {
                using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                socket.Connect(IPAddress.Loopback, port);
                socket.ReceiveTimeout = ReceiveTimeoutMs;

                socket.Send(BuildHello(endpointLength: 0x00FFFFFF));

                // The dispatcher rejects the frame and closes the connection.
                // Whatever happens, the server must keep accepting clients.
                WaitForClose(socket, ReceiveTimeoutMs);

                using var probe = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                probe.Connect(IPAddress.Loopback, port);
                Assert.True(probe.Connected);
            }
            finally
            {
                master.Stop();
            }
        }

        private static byte[] BuildHello(uint endpointLength)
        {
            using var buffer = new MemoryBuffer(64);
            buffer.Encode((uint)MessageType.Hello | ((uint)'F' << 24));
            buffer.Encode((UInt32)0);
            buffer.Encode((UInt32)0);
            buffer.Encode((UInt32)65536);
            buffer.Encode((UInt32)65536);
            buffer.Encode((UInt32)(1 << 20));
            buffer.Encode((UInt32)0);
            buffer.Encode(endpointLength);

            // Patch the size field, as MarkPositionAsSize does
            uint end = (uint)buffer.Position;
            buffer.Position = 4;
            buffer.Encode(end);
            buffer.Position = (int)end;

            var frame = new byte[buffer.Position];
            Array.Copy(buffer.Buffer, frame, frame.Length);
            return frame;
        }

        private static void WaitForClose(Socket socket, int timeoutMs)
        {
            var deadline = Environment.TickCount64 + timeoutMs;
            var scratch = new byte[256];

            while (Environment.TickCount64 < deadline)
            {
                if (!socket.Poll(200_000, SelectMode.SelectRead))
                {
                    continue;
                }

                try
                {
                    if (socket.Receive(scratch) <= 0)
                    {
                        return;
                    }
                }
                catch (SocketException)
                {
                    return;
                }
            }
        }

        private static int ReserveFreePort()
        {
            using var listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            return ((IPEndPoint)listener.LocalEndPoint!).Port;
        }
    }
}
