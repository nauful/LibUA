using System.Reflection;
using LibUA.Core;
using LibUA.Server;

namespace LibUA.Tests
{
    /// <summary>
    /// MonitoredItem queue overflow handling as per OPC UA Part 4, 5.12.1.5.
    /// A full queue discards its oldest value (DiscardOldest = true) or
    /// replaces its last value (DiscardOldest = false). With a queue size
    /// above 1, the value that follows the gap carries the Overflow InfoBit.
    /// </summary>
    public class MonitorQueueTests
    {
        // InfoType DataValue (bit 10) with the Overflow InfoBit (bit 7)
        private const uint OverflowBits = 0x480;

        private static readonly NodeId MonitoredNode = new(UAConst.Server_ServerStatus_CurrentTime);

        private readonly Application app = new();

        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void QueueSizeOne_KeepsLatestValue(bool discardOldest)
        {
            var mi = AddMonitoredItem(1, discardOldest);

            NotifyValues(1, 2, 3);

            var queued = Assert.Single(mi.QueueData);
            Assert.Equal(3, queued.Value);
            Assert.False(HasOverflowBit(queued));
        }

        [Fact]
        public void DiscardOldestTrue_KeepsLatestValuesAndFlagsOldest()
        {
            var mi = AddMonitoredItem(3, discardOldest: true);

            NotifyValues(1, 2, 3, 4, 5);

            Assert.Equal(new[] { 3, 4, 5 }, mi.QueueData.Select(dv => (int)dv.Value));
            Assert.Equal(new[] { true, false, false }, mi.QueueData.Select(HasOverflowBit));
        }

        [Fact]
        public void DiscardOldestFalse_ReplacesLastValueAndFlagsIt()
        {
            var mi = AddMonitoredItem(3, discardOldest: false);

            NotifyValues(1, 2, 3, 4, 5);

            Assert.Equal(new[] { 1, 2, 5 }, mi.QueueData.Select(dv => (int)dv.Value));
            Assert.Equal(new[] { false, false, true }, mi.QueueData.Select(HasOverflowBit));
        }

        [Theory]
        [InlineData(true, 3, new[] { 4, 5, 6 }, new[] { true, false, false })]
        [InlineData(false, 3, new[] { 1, 2, 6 }, new[] { false, false, true })]
        [InlineData(true, 1, new[] { 6 }, new[] { false })]
        [InlineData(false, 1, new[] { 6 }, new[] { false })]
        public void ShrunkQueue_DiscardsDownToNewSize(bool discardOldest, int newQueueSize, int[] expectedValues, bool[] expectedOverflow)
        {
            var mi = AddMonitoredItem(5, discardOldest);
            NotifyValues(1, 2, 3, 4, 5);

            // ModifyMonitoredItems trims immediately, the next value then overflows normally
            mi.QueueSize = newQueueSize;
            TrimQueue(mi);
            NotifyValues(6);

            Assert.Equal(expectedValues, mi.QueueData.Select(dv => (int)dv.Value));
            Assert.Equal(expectedOverflow, mi.QueueData.Select(HasOverflowBit));
        }

        [Theory]
        [InlineData(true, 3, new[] { 3, 4, 5 })]
        [InlineData(false, 3, new[] { 1, 2, 3 })]
        [InlineData(true, 1, new[] { 5 })]
        [InlineData(false, 1, new[] { 5 })]
        public void ShrunkQueue_TrimsImmediately(bool discardOldest, int newQueueSize, int[] expectedValues)
        {
            var mi = AddMonitoredItem(5, discardOldest);
            NotifyValues(1, 2, 3, 4, 5);

            mi.QueueSize = newQueueSize;
            TrimQueue(mi);

            Assert.Equal(expectedValues, mi.QueueData.Select(dv => (int)dv.Value));
        }

        [Fact]
        public void Overflow_PreservesSeverityAndTimestamps()
        {
            var mi = AddMonitoredItem(2, discardOldest: false);
            NotifyValues(1, 2);

            var source = DateTime.UtcNow.AddMinutes(-2);
            var server = DateTime.UtcNow.AddMinutes(-1);
            var incoming = new DataValue(3, StatusCode.UncertainGeneric, source, server);

            app.MonitorNotifyDataChange(MonitoredNode, incoming);

            var flagged = mi.QueueData.Last();
            Assert.Equal(3, flagged.Value);
            Assert.Equal((uint)StatusCode.UncertainGeneric | OverflowBits, flagged.StatusCode);
            Assert.Equal(source, flagged.SourceTimestamp);
            Assert.Equal(server, flagged.ServerTimestamp);
            Assert.Equal((uint)StatusCode.UncertainGeneric, incoming.StatusCode);
        }

        [Fact]
        public void Overflow_DoesNotChangeNotifiedDataValues()
        {
            var mi = AddMonitoredItem(2, discardOldest: false);

            var notified = NotifyValues(1, 2, 3);

            // The flagged value is a copy, the application can queue the same instance elsewhere
            Assert.True(HasOverflowBit(mi.QueueData.Last()));
            Assert.All(notified, dv => Assert.Equal((uint)StatusCode.Good, dv.StatusCode));
        }

        private MonitoredItem AddMonitoredItem(uint queueSize, bool discardOldest)
        {
            var mi = new MonitoredItem(new Subscription())
            {
                ItemToMonitor = new ReadValueId(MonitoredNode, NodeAttribute.Value, null, new QualifiedName()),
                Mode = MonitoringMode.Reporting,
                Parameters = new MonitoringParameters(1, 0, null, queueSize, discardOldest),
                QueueSize = (int)queueSize,
            };

            Assert.True(app.MonitorAdd(null, mi));
            return mi;
        }

        private DataValue[] NotifyValues(params int[] values)
        {
            var notified = values.Select(value => new DataValue(value, StatusCode.Good, DateTime.UtcNow)).ToArray();
            foreach (var dv in notified)
            {
                app.MonitorNotifyDataChange(MonitoredNode, dv);
            }

            return notified;
        }

        private void TrimQueue(MonitoredItem mi)
        {
            var method = typeof(Application).GetMethod("TrimMonitoredItemQueue",
                BindingFlags.Instance | BindingFlags.NonPublic);
            method!.Invoke(app, [mi]);
        }

        internal static bool HasOverflowBit(DataValue dv)
        {
            uint statusCode = dv.StatusCode ?? (uint)StatusCode.Good;
            return (statusCode & OverflowBits) == OverflowBits;
        }
    }
}
