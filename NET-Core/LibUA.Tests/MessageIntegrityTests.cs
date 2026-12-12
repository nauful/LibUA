using LibUA.Core;

namespace LibUA.Tests
{
    /// <summary>
    /// Message signatures must be compared without an early exit, and
    /// sign-and-encrypt padding must be uniform. Otherwise the padding
    /// length is attacker chosen and the digest comparison leaks matches.
    /// </summary>
    public class MessageIntegrityTests
    {
        private const int MessageEncodedBlockStart = 16;

        [Fact]
        public void SHAVerify_EqualDigest_ReturnsTrue()
        {
            var data = new byte[] { 1, 2, 3 };
            var hash = UASecurity.SHACalculate(data, SecurityPolicy.Basic256Sha256);

            Assert.True(UASecurity.SHAVerify(data, hash, SecurityPolicy.Basic256Sha256));
        }

        [Fact]
        public void SHAVerify_DifferentDigest_ReturnsFalse()
        {
            var data = new byte[] { 1, 2, 3 };
            var hash = UASecurity.SHACalculate(data, SecurityPolicy.Basic256Sha256);
            hash[0] ^= 0xFF;

            Assert.False(UASecurity.SHAVerify(data, hash, SecurityPolicy.Basic256Sha256));
        }

        [Fact]
        public void SHAVerify_DifferentLength_ReturnsFalse()
        {
            var data = new byte[] { 1, 2, 3 };
            var hash = UASecurity.SHACalculate(data, SecurityPolicy.Basic256Sha256);

            Assert.False(UASecurity.SHAVerify(data, hash[..^1], SecurityPolicy.Basic256Sha256));
        }

        [Fact]
        public void UnsecureSymmetric_NonUniformPadding_IsRejected()
        {
            var (buffer, keyset) = BuildSignedMessage(new byte[] { 0xBB, 0xBB, 0xBB, 0x03 });

            // Consume leaves Position at the chunk type byte
            buffer.Position = 3;

            var result = UASecurity.UnsecureSymmetric(
                buffer,
                tokenID: 1000,
                prevTokenID: null,
                MessageEncodedBlockStart,
                keyset,
                new[] { keyset },
                SecurityPolicy.Basic256Sha256,
                MessageSecurityMode.SignAndEncrypt,
                out _);

            Assert.Equal(StatusCode.BadSecurityChecksFailed, result);
        }

        [Fact]
        public void UnsecureSymmetric_ZeroPaddingLength_IsRejected()
        {
            // The length byte 0xFF would wrap the padding length to zero
            var (buffer, keyset) = BuildSignedMessage(new byte[] { 0xAA, 0xAA, 0xAA, 0xFF });
            buffer.Position = 3;

            var result = UASecurity.UnsecureSymmetric(
                buffer,
                tokenID: 1000,
                prevTokenID: null,
                MessageEncodedBlockStart,
                keyset,
                new[] { keyset },
                SecurityPolicy.Basic256Sha256,
                MessageSecurityMode.SignAndEncrypt,
                out _);

            Assert.Equal(StatusCode.BadSecurityChecksFailed, result);
        }

        private static (MemoryBuffer Buffer, SLChannel.Keyset Keyset) BuildSignedMessage(byte[] padding)
        {
            int sigSize = 32;
            var symKey = new byte[32];
            var symIv = new byte[16];
            var symSignKey = new byte[32];
            for (int i = 0; i < symKey.Length; i++) { symKey[i] = (byte)(i + 1); }
            for (int i = 0; i < symIv.Length; i++) { symIv[i] = (byte)(0x40 + i); }
            for (int i = 0; i < symSignKey.Length; i++) { symSignKey[i] = (byte)(0x80 + i); }

            var keyset = new SLChannel.Keyset(symSignKey, symKey, symIv);

            // Header (16) + sequence/request/body (12) + padding.
            using var plain = new MemoryBuffer(64);
            plain.Encode((uint)MessageType.Message | ((uint)'F' << 24));
            plain.Encode((UInt32)0);
            plain.Encode((UInt32)1);
            plain.Encode((UInt32)1000);
            plain.Encode((UInt32)1);
            plain.Encode((UInt32)1);
            plain.Encode((UInt32)0);
            plain.Append(padding);

            uint messageSize = (uint)(plain.Position + sigSize);
            int bodyEnd = plain.Position;

            // The signature covers the final header, so write the size first
            plain.Position = 4;
            plain.Encode(messageSize);
            plain.Position = bodyEnd;

            var signature = UASecurity.SymmetricSign(symSignKey,
                new ArraySegment<byte>(plain.Buffer, 0, plain.Position),
                SecurityPolicy.Basic256Sha256);
            Assert.Equal(sigSize, signature.Length);

            plain.Append(signature);
            Assert.Equal((int)messageSize, plain.Position);

            UASecurity.RijndaelEncryptInplace(
                new ArraySegment<byte>(plain.Buffer, MessageEncodedBlockStart, (int)messageSize - MessageEncodedBlockStart),
                symKey, symIv);

            var bytes = new byte[messageSize];
            Array.Copy(plain.Buffer, bytes, messageSize);
            plain.Dispose();

            return (new MemoryBuffer(bytes), keyset);
        }
    }
}
