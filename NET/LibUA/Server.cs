using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using LibUA.Core;
using Microsoft.Extensions.Logging;

namespace LibUA
{
    namespace Server
    {
        public class Master
        {
            public readonly Application App = null;
            public readonly int MaximumMessageSize = 0;

            protected int Port, Timeout, Backlog, MaxClients;
            protected ILogger logger = null;
            private Socket listener = null;
            private Thread listenerThread = null;
            private ManualResetEvent listenerAccepted = null;
            private ManualResetEvent listenerAbort = null;
            private Semaphore listenerAvailable = null;
            private int listenerGeneration = 0;
            private readonly List<NetDispatcherBase> dispatchers = null;
            private readonly object dispatchersLock = new object();

            public Master(Application App, int Port, int Timeout, int Backlog, int MaxClients, ILogger logger, int MaximumMessageSize = 1 << 20)
            {
                this.App = App;
                this.logger = logger;

                this.Port = Port;
                this.Timeout = Timeout;
                this.Backlog = Backlog;
                this.MaxClients = MaxClients;
                this.MaximumMessageSize = MaximumMessageSize;

                dispatchers = new List<NetDispatcherBase>();
            }

            public void Start()
            {
                Start(IPAddress.Any);
            }

            public void Start(IPAddress LocalEndpoint)
            {
                if (listener != null)
                {
                    Stop();
                }

                // A callback from an older listener must not add a dispatcher
                // to the restarted server
                Interlocked.Increment(ref listenerGeneration);

                listenerAccepted = new ManualResetEvent(false);
                listenerAbort = new ManualResetEvent(false);
                listenerAvailable = new Semaphore(MaxClients, MaxClients);

                IPEndPoint localEndPoint = new IPEndPoint(LocalEndpoint, Port);

                listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                listener.Bind(localEndPoint);
                listener.Listen(Backlog);

                listenerThread = new Thread(new ParameterizedThreadStart(ListenerThreadTarget));
                listenerThread.Start(this);
            }

            /// <summary>
            /// Stops accepting connections and closes the connected clients.
            /// </summary>
            /// <remarks>
            /// A dispatcher thread blocked in application code cannot be interrupted and may
            /// still be running when Stop returns. It calls SessionRelease when that code
            /// returns, so the application must not dispose state that SessionRelease uses
            /// until then.
            /// </remarks>
            public void Stop()
            {
                if (listener != null)
                {
                    // End the listener thread before disposing the socket it accepts on
                    listenerAbort.Set();
                    listenerAccepted.Set();
                    listenerThread?.Join();

                    listener.Dispose();
                    listener = null;
                }

                // Dispatcher threads remove themselves concurrently: close a snapshot
                NetDispatcherBase[] toClose;
                Monitor.Enter(dispatchersLock);
                try
                {
                    toClose = dispatchers.ToArray();
                }
                finally
                {
                    Monitor.Exit(dispatchersLock);
                }

                NetDispatcherBase.CloseAll(toClose);

                Monitor.Enter(dispatchersLock);
                try
                {
                    dispatchers.Clear();
                }
                finally
                {
                    Monitor.Exit(dispatchersLock);
                }
            }

            protected static void ListenerThreadTarget(object args)
            {
                (args as Master).ListenerThreadTarget();
            }

            protected void ListenerThreadTarget()
            {
                while (!listenerAbort.WaitOne(0))
                {
                    if (!listenerAvailable.WaitOne(100))
                    {
                        continue;
                    }

                    // Stop() can start while waiting for a free slot
                    if (listenerAbort.WaitOne(0))
                    {
                        listenerAvailable.Release();
                        break;
                    }

                    listenerAccepted.Reset();
                    var acceptState = new AcceptState(this, listener, listenerAccepted,
                        listenerAbort, listenerAvailable, listenerGeneration);
                    listener.BeginAccept(new AsyncCallback(AcceptCallback), acceptState);

                    // Stop() also sets listenerAccepted, but that can come before the Reset above
                    WaitHandle.WaitAny(new WaitHandle[] { listenerAccepted, listenerAbort });
                }
            }

            protected static void AcceptCallback(IAsyncResult ar)
            {
                (ar.AsyncState as AcceptState)?.Master.Accept(ar);
            }

            protected void Accept(IAsyncResult ar)
            {
                var state = ar.AsyncState as AcceptState;
                if (state == null)
                {
                    return;
                }

                Socket handler;
                try
                {
                    // Use the listener captured by this accept: Stop() may
                    // already have disposed it or Start() may have replaced it
                    handler = state.Listener.EndAccept(ar);
                }
                catch
                {
                    // Listener closed

                    state.Available.Release();
                    state.Accepted.Set();
                    return;
                }

                bool added = false;
                try
                {
                    if (handler != null)
                    {
                        handler.NoDelay = true;

                        Monitor.Enter(dispatchersLock);
                        try
                        {
                            // Stop() sets the abort event before taking its
                            // dispatcher snapshot, so an accept completing later
                            // must not add a connection that Stop() will not close
                            if (state.Generation == listenerGeneration && !state.Abort.WaitOne(0))
                            {
                                dispatchers.Add(new NetDispatcher(this, App, handler, logger));
                                added = true;
                            }
                        }
                        finally
                        {
                            Monitor.Exit(dispatchersLock);
                        }
                    }
                }
                catch (Exception ex)
                {
                    logger?.Log(LogLevel.Error, ex, "Error accepting connection from {endPoint}", state.Listener.LocalEndPoint);
                }

                if (!added)
                {
                    try
                    {
                        handler?.Close();
                    }
                    catch
                    {
                    }

                    state.Available.Release();
                }

                state.Accepted.Set();
            }

            internal void RemoveDispatcher(NetDispatcherBase netDispatcher)
            {
                Monitor.Enter(dispatchersLock);
                try
                {
                    if (dispatchers.Contains(netDispatcher))
                    {
                        dispatchers.Remove(netDispatcher);
                        listenerAvailable.Release();
                    }
                }
                finally
                {
                    Monitor.Exit(dispatchersLock);
                }
            }

            // Everything a pending BeginAccept callback needs. Capturing these
            // keeps a callback from an old listener from touching restarted state
            private sealed class AcceptState
            {
                public readonly Master Master;
                public readonly Socket Listener;
                public readonly ManualResetEvent Accepted;
                public readonly ManualResetEvent Abort;
                public readonly Semaphore Available;
                public readonly int Generation;

                public AcceptState(Master master, Socket listener, ManualResetEvent accepted,
                    ManualResetEvent abort, Semaphore available, int generation)
                {
                    Master = master;
                    Listener = listener;
                    Accepted = accepted;
                    Abort = abort;
                    Available = available;
                    Generation = generation;
                }
            }
        }

        public class ContinuationPointBrowse
        {
            public bool IsValid;
            public int Offset, MaxReferencesPerNode;
            public BrowseDescription Desc { get; protected set; }
            public ContinuationPointBrowse(BrowseDescription Desc, int MaxReferencesPerNode)
            {
                this.Desc = Desc;
                this.MaxReferencesPerNode = MaxReferencesPerNode;

                IsValid = false;
                Offset = 0;
            }
        }

        public class ContinuationPointHistory
        {
            public bool IsValid;
            public int Offset;
            public object Details;
            public TimestampsToReturn ReturnTimes;
            public HistoryReadValueId ReadId;

            public ContinuationPointHistory(object Details, TimestampsToReturn ReturnTimes, HistoryReadValueId ReadId)
            {
                this.Details = Details;
                this.ReturnTimes = ReturnTimes;
                this.ReadId = ReadId;

                IsValid = false;
                Offset = 0;
            }
        }

        public class NetDispatcherBase
        {
            public const int MaxContinuationPoints = 256;
            public const int MaxPublishRequests = 1024;
            public const int MaxMonitoredPerSubscription = 65536;
            public const int MaxTokenLifetime = 600 * 1000;
            public const uint MaxBrowseResults = 10000;
            public const uint MaxHistoryReadNodes = 256;
            public const uint MaxSubscriptionAcknowledgementsPerPublish = 16;

            // Message type, message size, secure channel ID, security token ID
            public const int MessageEncodedBlockStart = 16;
            public const int ChunkHeaderOverhead = 4 * 6;

            public const double UsableMessageSizeFactor = 0.8;
            public const int TLPaddingOverhead = 1024;
            private uint uaStatusCode = 0;
            public uint UAStatusCode
            {
                get { return uaStatusCode; }
                protected set { uaStatusCode = value; }
            }

            protected const int ErrorInternal = -1;
            protected const int ErrorParseFail = -2;
            protected const int ErrorRespWrite = -3;
            protected const int ErrorClosed = -4;

            public const int PulseInterval = 100;

            private const int DrainTimeoutMs = 200;
            private const int DrainPollUs = 50000;
            private const int DrainBufferSize = 4096;

            // Bounds socket.Send so a stalled client cannot wedge the
            // dispatcher thread and hang Close() forever
            private const int SendTimeoutMs = 5000;
            // Grace period for the dispatcher to exit on its own before
            // Close() disposes the socket to interrupt a blocking call
            private const int CloseJoinTimeoutMs = SendTimeoutMs + 2 * PulseInterval;

            protected Application app = null;
            protected ILogger logger = null;
            private readonly Master server = null;
            protected Socket socket = null;
            protected int maximumMessageSize;

            // Ensure publishes are in sequence and not in parallel
            private readonly object csDispatching = new object();

            protected Thread thread = null;
            protected volatile bool threadAbort = false;

            protected SLChannel config = null;

            protected UInt32 nextSubscriptionID = 1;
            protected Queue<RequestHeader> pendingNotificationRequests = null;
            protected Dictionary<uint, Queue<uint>> pendingSubscriptionAcknowledgements = null;
            //protected Dictionary<uint, Application.MonitorDispatcherConfiguration> monitorMap = null;
            //protected List<Application.MonitorDispatcherConfiguration> monitorList = null;

            protected Dictionary<UInt32, Subscription> subscriptionMap = null;

            protected Stack<int> availableContinuationPoints = null;
            protected Dictionary<int, ContinuationPointBrowse> continuationBrowse = null;
            protected Dictionary<int, ContinuationPointHistory> continuationHistory = null;

            public NetDispatcherBase(Master server, Application app, Socket socket, ILogger logger)
            {
                this.app = app;
                this.logger = logger;
                this.server = server;
                this.socket = socket;
                this.maximumMessageSize = server.MaximumMessageSize;

                socket.SendTimeout = SendTimeoutMs;

                this.UAStatusCode = (uint)StatusCode.Good;

                availableContinuationPoints = new Stack<int>();
                for (int i = MaxContinuationPoints - 1; i >= 0; i--)
                {
                    availableContinuationPoints.Push(1 + i);
                }
                continuationBrowse = new Dictionary<int, ContinuationPointBrowse>();
                continuationHistory = new Dictionary<int, ContinuationPointHistory>();

                pendingNotificationRequests = new Queue<RequestHeader>();
                pendingSubscriptionAcknowledgements = new Dictionary<uint, Queue<uint>>();
                //monitorMap = new Dictionary<uint, Application.MonitorDispatcherConfiguration>();
                //monitorList = new List<Application.MonitorDispatcherConfiguration>();

                subscriptionMap = new Dictionary<uint, Subscription>();

                thread = new Thread(new ParameterizedThreadStart(ThreadTarget));
            }

            protected static void ThreadTarget(object args)
            {
                (args as NetDispatcherBase).ThreadTarget();
            }

            // Skip MessageType and ChunkType, write MessageSize
            protected void MarkPositionAsSize(MemoryBuffer mb)
            {
                UInt32 pos = (UInt32)mb.Position;
                mb.Position = 4;
                mb.Encode(pos);
                mb.Position = (int)pos;
            }

            protected void MarkPositionAsSize(MemoryBuffer mb, UInt32 position)
            {
                int restorePos = mb.Position;
                mb.Position = 4;
                mb.Encode(position);
                mb.Position = restorePos;
            }

            private void TLError(uint statusCode)
            {
                var respBuf = new MemoryBuffer(1 << 10);
                bool succeeded = true;
                succeeded &= respBuf.Encode((uint)(MessageType.Error) | ((uint)'F' << 24));
                succeeded &= respBuf.Encode((UInt32)0);
                succeeded &= respBuf.Encode((UInt32)statusCode);
                succeeded &= respBuf.EncodeUAString(string.Format("TL error 0x{0}", statusCode.ToString("X")));

                if (succeeded)
                {
                    MarkPositionAsSize(respBuf);

                    try
                    {
                        socket.Send(respBuf.Buffer, respBuf.Position, SocketFlags.None);
                    }
                    catch (Exception ex)
                    {
                        // Disconnected, or socket already disposed by Close()
                        logger?.Log(LogLevel.Error, "Socket error {statusCode} for TL error 0x{errorCode:X}", statusCode, ex.Message);
                    }
                }

                logger?.Log(LogLevel.Error, "Sent TL error 0x{statusCode:X}", statusCode);
            }

            private void ThreadTarget()
            {
                var sessionInfo = new Application.SessionCreationInfo();

                try
                {
                    // Stop() may dispose the socket before this thread starts
                    sessionInfo.Endpoint = socket.RemoteEndPoint;
                    logger?.Log(LogLevel.Information, "Accepted connection from {endPoint}", sessionInfo.Endpoint);

                    ServeConnection(sessionInfo);
                }
                catch (Exception ex)
                {
                    // Application callbacks run on this thread: an exception
                    // must close this connection, not end the process
                    logger?.Log(LogLevel.Error, ex, "Error serving connection from {endPoint}", sessionInfo.Endpoint);
                }
                finally
                {
                    EndConnection(sessionInfo);
                }
            }

            private void ServeConnection(Application.SessionCreationInfo sessionInfo)
            {
                config = new SLChannel
                {
                    Endpoint = socket.RemoteEndPoint as IPEndPoint,
                    Session = app.SessionCreate(sessionInfo),
                    SLState = ConnectionState.Opening
                };

                int recvAccumSize = 0;
                var recvBuffer = new byte[maximumMessageSize];
                while (socket != null && socket.Connected)
                {
                    if (threadAbort)
                    {
                        break;
                    }

                    while (NeedsPulse())
                    {
                        Monitor.Enter(csDispatching);

                        try
                        {
                            //var sw = new System.Diagnostics.Stopwatch();
                            //sw.Start();
                            if (!Pulse())
                            {
                                logger?.Log(LogLevel.Error, "Pulse failed");
                                recvAccumSize = -1;
                                break;
                            }
                            //sw.Stop();
                            //Console.WriteLine("Pulse in {0}", sw.Elapsed.ToString());
                        }
                        catch (Exception)
                        {
                            // Send to peer failed (stalled or disposed socket):
                            // stop pulsing, the receive path tears down below
                            recvAccumSize = -1;
                            break;
                        }
                        finally
                        {
                            Monitor.Exit(csDispatching);
                        }

                        if (threadAbort)
                        {
                            break;
                        }
                    }

                    try
                    {
                        var checkRead = new List<Socket> { socket };
                        var checkError = new List<Socket> { socket };
                        Socket.Select(checkRead, null, checkError, PulseInterval * 1000);

                        if (checkError.Count > 0)
                        {
                            break;
                        }

                        if (checkRead.Count == 0)
                        {
                            continue;
                        }
                    }
                    catch (Exception)
                    {
                        // Disconnected or disposed while in Select
                        break;
                    }

                    int bytesAvailable = maximumMessageSize - recvAccumSize;
                    if (bytesAvailable < 0)
                    {
                        break;
                    }


                    int bytesRead;
                    try
                    {
                        bytesRead = socket.Receive(recvBuffer, recvAccumSize, bytesAvailable, SocketFlags.None);
                    }
                    catch
                    {
                        break;
                    }

                    if (bytesRead == 0)
                    {
                        // Disconnected
                        break;
                    }

                    recvAccumSize += bytesRead;
                    if (recvAccumSize > maximumMessageSize)
                    {
                        logger?.Log(LogLevel.Error, "Received {recvAccumSize} but maximum message size is {maximumMessageSize}", recvAccumSize, maximumMessageSize);
                        break;
                    }

                    while (recvAccumSize > 0 && UAStatusCode == (uint)StatusCode.Good)
                    {
                        Monitor.Enter(csDispatching);
                        int consumedSize = -1;

                        try
                        {
                            consumedSize = Consume(new MemoryBuffer(recvBuffer, recvAccumSize));
                        }
                        catch (NotImplementedException)
                        {
                            if (UAStatusCode == (uint)StatusCode.Good) { UAStatusCode = (uint)StatusCode.BadNotImplemented; }
                            consumedSize = ErrorInternal;
                        }
                        catch (Exception)
                        {
                            consumedSize = ErrorInternal;
                        }
                        finally
                        {
                            Monitor.Exit(csDispatching);
                        }

                        if (consumedSize < 0)
                        {
                            if (UAStatusCode == (uint)StatusCode.Good)
                            {
                                if (consumedSize == ErrorInternal) { UAStatusCode = (uint)StatusCode.BadInternalError; }
                                if (consumedSize == ErrorParseFail) { UAStatusCode = (uint)StatusCode.BadDecodingError; }
                                if (consumedSize == ErrorRespWrite) { UAStatusCode = (uint)StatusCode.BadEncodingLimitsExceeded; }
                                if (consumedSize == ErrorClosed) { UAStatusCode = (uint)StatusCode.BadConnectionClosed; }
                            }

                            // Handler failed
                            recvAccumSize = -1;
                            break;
                        }
                        else if (consumedSize == 0)
                        {
                            // Not enough to read a message
                            break;
                        }
                        else if (consumedSize >= recvAccumSize)
                        {
                            if (consumedSize > recvAccumSize)
                            {
                                logger?.Log(LogLevel.Error, "Consumed {consumedSize} but accumulated message size is {recvAccumSize}", consumedSize, recvAccumSize);
                            }

                            recvAccumSize = 0;
                        }
                        else
                        {
                            int newSize = recvAccumSize - consumedSize;

                            var newRecvBuffer = new byte[maximumMessageSize];
                            Array.Copy(recvBuffer, consumedSize, newRecvBuffer, 0, newSize);
                            recvBuffer = newRecvBuffer;

                            recvAccumSize = newSize;
                        }

                        if (UAStatusCode != (uint)StatusCode.Good)
                        {
                            threadAbort = true;
                        }
                    }

                    // Cannot receive more or process existing
                    if (recvAccumSize >= maximumMessageSize)
                    {
                        logger?.Log(LogLevel.Error, "Received {recvAccumSize} but maximum message size is {maximumMessageSize}", recvAccumSize, maximumMessageSize);
                        break;
                    }

                    if (recvAccumSize < 0)
                    {
                        break;
                    }
                }

                if (UAStatusCode != (uint)StatusCode.Good)
                {
                    TLError(UAStatusCode);
                }
            }

            private void EndConnection(Application.SessionCreationInfo sessionInfo)
            {
                // config is null when SessionCreate threw: there is nothing to release
                if (config != null)
                {
                    // Before SessionRelease so the application still sees a valid session.
                    // MonitorRemove can be overridden: an exception must not skip the teardown
                    try
                    {
                        DeleteAllSubscriptions();
                    }
                    catch (Exception ex)
                    {
                        logger?.Log(LogLevel.Error, ex, "Error removing monitored items for {endPoint}", sessionInfo.Endpoint);
                    }
                }

                if (config?.Session != null)
                {
                    try
                    {
                        app.SessionRelease(config.Session);
                    }
                    catch (Exception ex)
                    {
                        logger?.Log(LogLevel.Error, ex, "Error releasing session for {endPoint}", sessionInfo.Endpoint);
                    }
                }

                try
                {
                    socket.Shutdown(SocketShutdown.Send);
                    DrainReceiveBuffer();
                    socket.Close();
                }
                catch (Exception)
                {
                    // Disconnected or already disposed
                }

                server.RemoveDispatcher(this);

                logger?.Log(LogLevel.Information, "Ended connection from {endPoint}", sessionInfo.Endpoint);
            }

            virtual protected bool NeedsPulse()
            {
                return false;
            }

            virtual protected bool Pulse()
            {
                return false;
            }

            virtual protected int Consume(MemoryBuffer recvBuf)
            {
                return -1;
            }

            // Monitored items are registered in the application, which is
            // shared by all connections, and would keep queueing data changes
            // after the subscriptions that own them are gone
            private protected void DeleteAllSubscriptions()
            {
                // Drop the subscriptions first: a throwing MonitorRemove
                // override must not leave them registered
                var subscriptions = new List<Subscription>(subscriptionMap.Values);
                subscriptionMap.Clear();

                foreach (var sub in subscriptions)
                {
                    var items = new List<MonitoredItem>(sub.MonitoredItems.Values);

                    foreach (var mi in items)
                    {
                        try
                        {
                            app.MonitorRemove(config.Session, mi);
                        }
                        catch (Exception ex)
                        {
                            // Best effort: one broken item must not strand the rest
                            logger?.Log(LogLevel.Error, ex, "Error removing monitored item for {endPoint}", config.Endpoint);
                        }
                    }
                }
            }

            private void DrainReceiveBuffer()
            {
                var drainBuffer = new byte[DrainBufferSize];

                try
                {
                    socket.ReceiveTimeout = DrainTimeoutMs;

                    while (socket.Poll(DrainPollUs, SelectMode.SelectRead) && socket.Available > 0)
                    {
                        if (socket.Receive(drainBuffer) <= 0)
                        {
                            break;
                        }
                    }
                }
                catch (Exception)
                {
                }
            }

            public void Close()
            {
                CloseAll(new[] { this });
            }

            // The dispatchers share each wait, so closing several takes no longer than closing one
            internal static void CloseAll(NetDispatcherBase[] dispatchers)
            {
                // Signal the dispatchers and let ThreadTarget own the
                // socket teardown. Closing the socket here races with
                // ThreadTarget and throws ObjectDisposedException
                foreach (var dispatcher in dispatchers)
                {
                    dispatcher.threadAbort = true;
                }

                var waited = Stopwatch.StartNew();
                foreach (var dispatcher in dispatchers)
                {
                    if (!dispatcher.JoinThread(CloseJoinTimeoutMs - waited.ElapsedMilliseconds))
                    {
                        // Still wedged in a blocking call: dispose the
                        // socket to interrupt it, then wait for the exit
                        try
                        {
                            dispatcher.socket?.Close();
                        }
                        catch
                        {
                        }
                    }
                }

                waited.Restart();
                foreach (var dispatcher in dispatchers)
                {
                    // A thread blocked in an application callback cannot be
                    // interrupted: stop waiting so Close() cannot hang
                    if (!dispatcher.JoinThread(CloseJoinTimeoutMs - waited.ElapsedMilliseconds))
                    {
                        dispatcher.logger?.Log(LogLevel.Warning, "Dispatcher for {endPoint} did not exit after close", dispatcher.config?.Endpoint);
                    }

                    dispatcher.thread = null;
                    dispatcher.server.RemoveDispatcher(dispatcher);
                }
            }

            private bool JoinThread(long timeoutMs)
            {
                Thread current = thread;

                // A dispatcher cannot join itself: its teardown runs when the
                // application callback returns
                if (current == null || current == Thread.CurrentThread || !current.IsAlive)
                {
                    return true;
                }

                return current.Join((int)Math.Max(0, timeoutMs));
            }
        }
    }
}
