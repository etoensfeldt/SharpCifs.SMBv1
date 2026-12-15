using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SharpCifs;
using SharpCifs.Smb;
using SharpCifs.Util;

namespace TestSharpCifs
{
    /// <summary>
    /// One server must not affect the connections to others. Runs against fake servers on loopback,
    /// no SMB server needed.
    /// </summary>
    [TestClass]
    [DoNotParallelize]
    public class ConnectionIsolationTests
    {
        [TestCleanup]
        public void RestoreDefaults()
        {
            LogStream.SetInstance(Console.Error);
            Config.SetProperty("jcifs.smb.client.responseTimeout", "30000");
            Config.SetProperty("jcifs.smb.client.soTimeout", "35000");
            SmbFile.Initialize();
        }

        [TestMethod]
        public void ClearingTheCacheDoesNotInterruptAConnectionBeingEstablished()
        {
            Config.SetProperty("jcifs.smb.client.responseTimeout", "4000");
            SmbFile.Initialize();
            // TEST-NET-1 (RFC 5737): never answers, so the attempt stays in the connecting phase.
            var logon = new LogonAttempt(IPAddress.Parse("192.0.2.1"), 445);
            if (logon.Wait(TimeSpan.FromSeconds(1)))
            {
                Assert.Inconclusive("The network rejects 192.0.2.1 at once: " + logon.Error?.Message);
            }

            using var log = new StringWriter();
            LogStream.SetInstance(log);

            SmbSession.ClearCachedConnections();

            Assert.IsFalse(logon.Wait(TimeSpan.FromMilliseconds(500)), "Clearing the cache waited for the attempt or ended it.");
            Assert.IsTrue(logon.Wait(TimeSpan.FromSeconds(20)), "The attempt never ended.");
            // An interrupted attempt is started again without a word and fails in the same way, only later.
            Assert.AreEqual(string.Empty, log.ToString());
            StringAssert.Contains(logon.Error.ToString(), "Connection timeout");
        }

        /// <summary>Red on Linux only: Windows completes asynchronous socket calls without a worker thread.</summary>
        [TestMethod]
        public void ConnectingNeedsNoThreadPoolThread()
        {
            using var server = new FakeServer(closeAtOnce: true);
            ThreadPool.GetMaxThreads(out int maxWorkers, out int maxIo);
            ThreadPool.GetMinThreads(out int minWorkers, out int minIo);
            using var release = new ManualResetEventSlim();
            var blockers = new List<Task>();
            try
            {
                Assert.IsTrue(ThreadPool.SetMaxThreads(minWorkers, maxIo));
                for (int i = 0; i < minWorkers * 2; i++)
                {
                    blockers.Add(Task.Run(() => release.Wait()));
                }

                var stopwatch = Stopwatch.StartNew();
                var logon = LogonTo(server);

                Assert.IsTrue(logon.Wait(TimeSpan.FromSeconds(10)), "The attempt waited for the exhausted thread pool.");
                Console.WriteLine($"finished after {stopwatch.ElapsedMilliseconds} ms");
            }
            finally
            {
                release.Set();
                Task.WaitAll(blockers.ToArray());
                ThreadPool.SetMaxThreads(maxWorkers, maxIo);
                ThreadPool.SetMinThreads(minWorkers, minIo);
            }
        }

        [TestMethod]
        public void AbandonedAttemptsDoNotPileUp()
        {
            Config.SetProperty("jcifs.smb.client.responseTimeout", "300");
            Config.SetProperty("jcifs.smb.client.soTimeout", "3000");
            SmbFile.Initialize();
            using var server = new FakeServer(closeAtOnce: false);

            for (int i = 0; i < 10; i++)
            {
                Assert.IsTrue(LogonTo(server).Wait(TimeSpan.FromSeconds(10)));
            }
            // Attempts that still wait for an earlier one would connect now, one every 3 s.
            Thread.Sleep(TimeSpan.FromSeconds(10));

            Assert.IsTrue(server.Connections <= 4, $"{server.Connections} connections for 10 attempts within 6 s.");
        }

        private static LogonAttempt LogonTo(FakeServer server) => new LogonAttempt(IPAddress.Loopback, server.Port);

        private sealed class LogonAttempt
        {
            private readonly ManualResetEventSlim _finished = new ManualResetEventSlim();

            public LogonAttempt(IPAddress address, int port)
            {
                // Not on the thread pool, which one of the tests exhausts.
                new Thread(() =>
                {
                    try
                    {
                        SmbSession.Logon(new UniAddress(address), port, new NtlmPasswordAuthentication("", "user", "password"));
                    }
                    catch (Exception e)
                    {
                        Error = e;
                    }
                    _finished.Set();
                })
                { IsBackground = true }.Start();
            }

            public Exception Error { get; private set; }

            public bool Wait(TimeSpan timeout) => _finished.Wait(timeout);
        }

        /// <summary>Accepts connections and never answers.</summary>
        private sealed class FakeServer : IDisposable
        {
            private readonly TcpListener _listener = new TcpListener(IPAddress.Loopback, 0);
            private readonly List<Socket> _clients = new List<Socket>();

            public FakeServer(bool closeAtOnce)
            {
                _listener.Start();
                Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
                new Thread(() =>
                {
                    try
                    {
                        while (true)
                        {
                            var client = _listener.AcceptSocket();
                            lock (_clients)
                            {
                                _clients.Add(client);
                                Connections = _clients.Count;
                            }
                            if (closeAtOnce)
                            {
                                client.Dispose();
                            }
                        }
                    }
                    catch (SocketException)
                    {
                        // The listener has been stopped.
                    }
                })
                { IsBackground = true }.Start();
            }

            public int Port { get; }

            public volatile int Connections;

            public void Dispose()
            {
                _listener.Stop();
                lock (_clients)
                {
                    _clients.ForEach(client => client.Dispose());
                }
            }
        }
    }
}
