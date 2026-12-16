using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using LibUA.Core;

namespace LibUA.Tests
{
    /// <summary>
    /// Minimal binary OPC UA client for security tests. Speaks just enough
    /// Hello/Open/CreateSession/ActivateSession to reach the handler under
    /// test without pulling in LibUA.Client behaviour.
    /// </summary>
    internal sealed class RawUaClient : IDisposable
    {
        private const int ReceiveTimeoutMs = 15000;
        private const uint RequestedLifetime = 600000;

        private readonly Socket socket;
        private uint sequenceNumber = 1;
        private uint requestId = 1;

        public uint ChannelId { get; private set; }
        public uint TokenId { get; private set; }
        public NodeId AuthToken { get; private set; }
        public byte[] ServerNonce { get; private set; } = Array.Empty<byte>();
        public byte[] ServerCertificate { get; private set; } = Array.Empty<byte>();

        public RawUaClient(int port)
        {
            socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            socket.Connect(IPAddress.Loopback, port);
            socket.ReceiveTimeout = ReceiveTimeoutMs;
        }

        public void Hello()
        {
            var frame = new FrameBuilder();
            frame.EncodeMessageHeader(MessageType.Hello);
            frame.Buffer.Encode((UInt32)0);
            frame.Buffer.Encode((UInt32)65536);
            frame.Buffer.Encode((UInt32)65536);
            frame.Buffer.Encode((UInt32)(1 << 20));
            frame.Buffer.Encode((UInt32)0);
            frame.Buffer.EncodeUAString("urn:libua:test");
            Send(frame);

            var response = ReceiveFrame();
            Assert.NotNull(response);
            Assert.Equal((uint)MessageType.Acknowledge, ReadMessageType(response!));
        }

        public void Open(MessageSecurityMode mode = MessageSecurityMode.None)
        {
            var frame = new FrameBuilder();
            frame.EncodeMessageHeader(MessageType.Open);
            frame.Buffer.Encode((UInt32)0);
            frame.Buffer.EncodeUAString(Types.SLSecurityPolicyUris[(int)SecurityPolicy.None]);
            frame.Buffer.EncodeUAByteString(null);
            frame.Buffer.EncodeUAByteString(null);
            frame.Buffer.Encode(NextSequence());
            frame.Buffer.Encode(NextRequest());
            frame.Buffer.Encode(new NodeId((uint)RequestCode.OpenSecureChannelRequest));
            frame.Buffer.Encode(NewRequestHeader(NodeId.Zero));

            frame.Buffer.Encode((UInt32)0);
            frame.Buffer.Encode((UInt32)SecurityTokenRequestType.Issue);
            frame.Buffer.Encode((uint)mode);
            frame.Buffer.EncodeUAByteString(null);
            frame.Buffer.Encode(RequestedLifetime);
            Send(frame);

            var response = ReceiveFrame();
            Assert.NotNull(response);
            Assert.Equal((uint)MessageType.Open, ReadMessageType(response!));

            var body = new MemoryBuffer(response!);
            body.Position = 8;
            body.Decode(out uint channelId);
            body.DecodeUAString(out string _);
            body.DecodeUAByteString(out byte[] _);
            body.DecodeUAByteString(out byte[] _);
            body.Decode(out uint _);
            body.Decode(out uint _);
            body.Decode(out NodeId _);
            body.Decode(out ResponseHeader _);
            body.Decode(out uint _);
            body.Decode(out uint responseChannelId);
            body.Decode(out uint tokenId);
            body.Decode(out ulong _);
            body.Decode(out uint _);
            body.DecodeUAByteString(out byte[] _);

            ChannelId = responseChannelId;
            TokenId = tokenId;
        }

        public void CreateSession()
        {
            var frame = new FrameBuilder();
            frame.EncodeServiceHeader(MessageType.Message, ChannelId, TokenId,
                NextSequence(), NextRequest(), (uint)RequestCode.CreateSessionRequest);
            frame.Buffer.Encode(NewRequestHeader(NodeId.Zero));

            var description = new ApplicationDescription(
                "urn:libua:test", "urn:libua:test", new LocalizedText("en", "test"),
                ApplicationType.Client, null, null, null);
            frame.Buffer.Encode(description);
            // ServerUri, EndpointUrl, SessionName
            frame.Buffer.EncodeUAString("urn:libua:server");
            frame.Buffer.EncodeUAString("urn:libua:test");
            frame.Buffer.EncodeUAString("test");
            frame.Buffer.EncodeUAByteString(null);
            frame.Buffer.EncodeUAByteString(null);
            frame.Buffer.Encode((double)60000);
            frame.Buffer.Encode((UInt32)0);
            Send(frame);

            var response = ReceiveFrame();
            Assert.NotNull(response);
            Assert.True(ReadMessageType(response!) == (uint)MessageType.Message,
                $"CreateSession type {ReadMessageType(response!):X} status {ReadStatusCode(response!):X}");

            var body = new MemoryBuffer(response!);
            body.Position = 8;
            body.Decode(out uint _);
            body.Decode(out uint _);
            body.Decode(out uint _);
            body.Decode(out uint _);
            body.Decode(out NodeId _);
            body.Decode(out ResponseHeader _);
            body.Decode(out NodeId _);
            body.Decode(out NodeId authToken);
            body.Decode(out double _);
            body.DecodeUAByteString(out byte[] serverNonce);
            body.DecodeUAByteString(out byte[] serverCertificate);

            AuthToken = authToken;
            ServerNonce = serverNonce ?? Array.Empty<byte>();
            ServerCertificate = serverCertificate ?? Array.Empty<byte>();
        }

        public byte[] ActivateSession(X509Certificate2 identityCertificate, bool includeSignature)
        {
            var frame = new FrameBuilder();
            frame.EncodeServiceHeader(MessageType.Message, ChannelId, TokenId,
                NextSequence(), NextRequest(), (uint)RequestCode.ActivateSessionRequest);
            frame.Buffer.Encode(NewRequestHeader(AuthToken));

            frame.Buffer.EncodeUAString((string)null);
            frame.Buffer.EncodeUAByteString(null);
            frame.Buffer.Encode((UInt32)0xFFFFFFFFu);
            frame.Buffer.Encode((UInt32)0xFFFFFFFFu);

            frame.Buffer.Encode(new NodeId(UAConst.X509IdentityToken_Encoding_DefaultBinary));
            frame.Buffer.Encode((byte)1);
            int sizePosition = frame.Buffer.Position;
            frame.Buffer.Encode((UInt32)0);
            int tokenStart = frame.Buffer.Position;
            frame.Buffer.EncodeUAString("0");
            frame.Buffer.EncodeUAByteString(identityCertificate.Export(X509ContentType.Cert));
            int tokenEnd = frame.Buffer.Position;
            frame.Buffer.Position = sizePosition;
            frame.Buffer.Encode((uint)(tokenEnd - tokenStart));
            frame.Buffer.Position = tokenEnd;

            if (includeSignature)
            {
                frame.Buffer.EncodeUAString(Types.SignatureAlgorithmSha256);
                frame.Buffer.EncodeUAByteString(new byte[256]);
            }
            else
            {
                frame.Buffer.EncodeUAString((string)null);
                frame.Buffer.EncodeUAByteString(null);
            }

            Send(frame);
            return ReceiveFrame() ?? Array.Empty<byte>();
        }

        public byte[] ActivateUsername(string username, byte[] passwordCiphertext, string algorithm)
        {
            var frame = new FrameBuilder();
            frame.EncodeServiceHeader(MessageType.Message, ChannelId, TokenId,
                NextSequence(), NextRequest(), (uint)RequestCode.ActivateSessionRequest);
            frame.Buffer.Encode(NewRequestHeader(AuthToken));

            frame.Buffer.EncodeUAString((string)null);
            frame.Buffer.EncodeUAByteString(null);
            frame.Buffer.Encode((UInt32)0xFFFFFFFFu);
            frame.Buffer.Encode((UInt32)0xFFFFFFFFu);

            frame.Buffer.Encode(new NodeId(UAConst.UserNameIdentityToken_Encoding_DefaultBinary));
            frame.Buffer.Encode((byte)1);
            int sizePosition = frame.Buffer.Position;
            frame.Buffer.Encode((UInt32)0);
            int tokenStart = frame.Buffer.Position;
            frame.Buffer.EncodeUAString("0");
            frame.Buffer.EncodeUAString(username);
            frame.Buffer.EncodeUAByteString(passwordCiphertext);
            frame.Buffer.EncodeUAString(algorithm);
            int tokenEnd = frame.Buffer.Position;
            frame.Buffer.Position = sizePosition;
            frame.Buffer.Encode((uint)(tokenEnd - tokenStart));
            frame.Buffer.Position = tokenEnd;

            frame.Buffer.EncodeUAString((string)null);
            frame.Buffer.EncodeUAByteString(null);
            Send(frame);
            return ReceiveFrame() ?? Array.Empty<byte>();
        }

        public byte[] ActivateAnonymous()
        {
            var frame = new FrameBuilder();
            frame.EncodeServiceHeader(MessageType.Message, ChannelId, TokenId,
                NextSequence(), NextRequest(), (uint)RequestCode.ActivateSessionRequest);
            frame.Buffer.Encode(NewRequestHeader(AuthToken));

            frame.Buffer.EncodeUAString((string)null);
            frame.Buffer.EncodeUAByteString(null);
            frame.Buffer.Encode((UInt32)0xFFFFFFFFu);
            frame.Buffer.Encode((UInt32)0xFFFFFFFFu);

            frame.Buffer.Encode(new NodeId(UAConst.AnonymousIdentityToken_Encoding_DefaultBinary));
            frame.Buffer.Encode((byte)1);
            int sizePosition = frame.Buffer.Position;
            frame.Buffer.Encode((UInt32)0);
            int tokenStart = frame.Buffer.Position;
            frame.Buffer.EncodeUAString("0");
            int tokenEnd = frame.Buffer.Position;
            frame.Buffer.Position = sizePosition;
            frame.Buffer.Encode((uint)(tokenEnd - tokenStart));
            frame.Buffer.Position = tokenEnd;

            frame.Buffer.EncodeUAString((string)null);
            frame.Buffer.EncodeUAByteString(null);
            Send(frame);
            return ReceiveFrame() ?? Array.Empty<byte>();
        }

        public void SendPublishWithAcks(uint[] subscriptionIds)
        {
            var frame = new FrameBuilder();
            frame.EncodeServiceHeader(MessageType.Message, ChannelId, TokenId,
                NextSequence(), NextRequest(), (uint)RequestCode.PublishRequest);
            frame.Buffer.Encode(NewRequestHeader(AuthToken));

            frame.Buffer.Encode((uint)subscriptionIds.Length);
            for (int i = 0; i < subscriptionIds.Length; i++)
            {
                frame.Buffer.Encode(subscriptionIds[i]);
                frame.Buffer.Encode((uint)i);
            }

            Send(frame);
        }

        public static uint ReadMessageType(byte[] frame)
        {
            return (uint)(frame[0] | (frame[1] << 8) | (frame[2] << 16));
        }

        public static uint ReadStatusCode(byte[] frame)
        {
            return frame.Length >= 12 ? BitConverter.ToUInt32(frame, 8) : 0;
        }

        private void Send(FrameBuilder frame)
        {
            frame.Finish();
            socket.Send(frame.Buffer.Buffer, 0, frame.Buffer.Position, SocketFlags.None);
        }

        private byte[]? ReceiveFrame()
        {
            var header = new byte[8];
            int read = 0;

            try
            {
                while (read < header.Length)
                {
                    int n = socket.Receive(header, read, header.Length - read, SocketFlags.None);
                    if (n == 0) { return null; }
                    read += n;
                }

                uint size = BitConverter.ToUInt32(header, 4);
                var frame = new byte[size];
                Array.Copy(header, frame, header.Length);
                read = header.Length;

                while (read < frame.Length)
                {
                    int n = socket.Receive(frame, read, frame.Length - read, SocketFlags.None);
                    if (n == 0) { return null; }
                    read += n;
                }

                return frame;
            }
            catch (SocketException)
            {
                return null;
            }
        }

        private uint NextSequence() => sequenceNumber++;

        private uint NextRequest() => requestId++;

        private static RequestHeader NewRequestHeader(NodeId authToken)
        {
            return new RequestHeader
            {
                AuthToken = authToken,
                Timestamp = DateTime.UtcNow,
                RequestHandle = 1,
            };
        }

        public void Dispose() => socket.Dispose();

        private sealed class FrameBuilder
        {
            public MemoryBuffer Buffer { get; } = new(1024);

            public void EncodeMessageHeader(MessageType type)
            {
                Buffer.Encode((uint)type | ((uint)'F' << 24));
                Buffer.Encode((UInt32)0);
            }

            public void EncodeServiceHeader(MessageType type, uint channelId, uint tokenId,
                uint sequence, uint request, uint requestCode)
            {
                EncodeMessageHeader(type);
                Buffer.Encode(channelId);
                Buffer.Encode(tokenId);
                Buffer.Encode(sequence);
                Buffer.Encode(request);
                Buffer.Encode(new NodeId(requestCode));
            }

            public void Finish()
            {
                uint end = (uint)Buffer.Position;
                Buffer.Position = 4;
                Buffer.Encode(end);
                Buffer.Position = (int)end;
            }
        }
    }
}
