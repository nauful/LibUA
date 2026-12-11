using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using LibUA.Core;
using LibUA.Server;

namespace LibUA.Tests
{
    /// <summary>
    /// Guards the generated namespace 0 address space built by
    /// Application.SetupDefaultAddressSpace(): every node, attribute and
    /// reference (in order) must stay the same.
    /// </summary>
    public class DefaultAddressSpaceTests
    {
        // SHA-256 of Dump() for the default address space. Update only when
        // the namespace 0 model is meant to change.
        private const string ExpectedDumpHash = "C151D8233CCDDE4D9ED60131B12D3923F580A419ED63520B52A3DFC5B8260C06";

        private sealed class AddressSpaceApplication : Application
        {
            public IReadOnlyDictionary<NodeId, Node> Table => AddressSpaceTable;
        }

        [Fact]
        public void DefaultAddressSpace_HasExpectedNodeAndReferenceCounts()
        {
            var app = new AddressSpaceApplication();

            Assert.Equal(1514, app.Table.Count);
            // 5118 generated references plus BaseDataType Organizes
            // DataTypesFolder, added by the Application constructor
            Assert.Equal(5119, app.Table.Values.Sum(n => n.References.Count));
            Assert.All(app.Table, kv => Assert.Equal(kv.Key, kv.Value.Id));
        }

        [Fact]
        public void DefaultAddressSpace_MatchesKnownDump()
        {
            var app = new AddressSpaceApplication();

            var dump = Dump(app.Table);
            var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(dump)));

            if (hash != ExpectedDumpHash)
            {
                // Keep the dump so it can be diffed against one from a known good build
                var dumpPath = Path.Combine(Path.GetTempPath(), $"LibUA-DefaultAddressSpace-{hash}.txt");
                File.WriteAllText(dumpPath, dump);
                Assert.Fail($"Dump hash {hash} differs from {ExpectedDumpHash}, dump written to {dumpPath}");
            }
        }

        // One line per node sorted by NodeId, then its references in list
        // order, so the result does not depend on dictionary insertion order.
        private static string Dump(IReadOnlyDictionary<NodeId, Node> table)
        {
            var sb = new StringBuilder();
            var nodes = table.Values
                .OrderBy(n => n.Id.NamespaceIndex)
                .ThenBy(n => n.Id.IdType)
                .ThenBy(n => n.Id.NumericIdentifier)
                .ThenBy(n => n.Id.ToString(), StringComparer.Ordinal);

            foreach (var node in nodes)
            {
                sb.Append(node.GetType().Name)
                    .Append(' ').Append(Format(node.Id))
                    .Append(" class=").Append(node.Class)
                    .Append(" browseName=").Append(node.BrowseName.NamespaceIndex).Append(':').Append(Format(node.BrowseName.Name))
                    .Append(" displayName=").Append(Format(node.DisplayName))
                    .Append(" description=").Append(Format(node.Description))
                    .Append(" writeMask=").Append(node.WriteMask)
                    .Append(" userWriteMask=").Append(node.UserWriteMask);

                switch (node)
                {
                    case NodeObject n:
                        sb.Append(" eventNotifier=").Append(n.EventNotifier);
                        break;
                    case NodeObjectType n:
                        sb.Append(" isAbstract=").Append(n.IsAbstract);
                        break;
                    case NodeVariable n:
                        sb.Append(" value=").Append(FormatValue(n.Value))
                            .Append(" dataType=").Append(Format(n.DataType))
                            .Append(" accessLevel=").Append((int)n.AccessLevel)
                            .Append(" userAccessLevel=").Append((int)n.UserAccessLevel)
                            .Append(" minimumResamplingInterval=").Append(n.MinimumResamplingInterval.ToString("R", CultureInfo.InvariantCulture))
                            .Append(" historizing=").Append(n.IsHistorizing)
                            .Append(" valueRank=").Append(n.ValueRank);
                        break;
                    case NodeVariableType n:
                        sb.Append(" value=").Append(FormatValue(n.Value))
                            .Append(" dataType=").Append(Format(n.DataType))
                            .Append(" isAbstract=").Append(n.IsAbstract);
                        break;
                    case NodeReferenceType n:
                        sb.Append(" isAbstract=").Append(n.IsAbstract)
                            .Append(" symmetric=").Append(n.IsSymmetric)
                            .Append(" inverseName=").Append(Format(n.InverseName));
                        break;
                    case NodeMethod n:
                        sb.Append(" executable=").Append(n.IsExecutable)
                            .Append(" userExecutable=").Append(n.IsUserExecutable);
                        break;
                    case NodeView n:
                        sb.Append(" containsNoLoops=").Append(n.ContainsNoLoops)
                            .Append(" eventNotifier=").Append(n.EventNotifier);
                        break;
                    case NodeDataType n:
                        sb.Append(" isAbstract=").Append(n.IsAbstract);
                        break;
                }
                sb.Append('\n');

                foreach (var r in node.References)
                {
                    sb.Append("  ").Append(Format(r.ReferenceType))
                        .Append(r.IsInverse ? " <- " : " -> ")
                        .Append(Format(r.Target)).Append('\n');
                }
            }

            return sb.ToString();
        }

        private static string Format(NodeId? id)
        {
            return id == null ? "null" : id.ToString();
        }

        private static string Format(LocalizedText? text)
        {
            return text == null ? "null" : Format(text.Locale) + "/" + Format(text.Text);
        }

        private static string Format(string? s)
        {
            return s == null ? "null" : "\"" + s.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\n", "\\n") + "\"";
        }

        private static string FormatValue(object? value)
        {
            return value switch
            {
                null => "null",
                Array a => value.GetType().Name + "[" + string.Join(",", a.Cast<object?>().Select(FormatValue)) + "]",
                _ => value.GetType().Name + ":" + Convert.ToString(value, CultureInfo.InvariantCulture),
            };
        }
    }
}
