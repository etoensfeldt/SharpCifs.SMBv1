using System;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SharpCifs.Smb;

namespace TestSharpCifs
{
    /// <summary>
    /// Several servers behind one IP address, each with its own port. Runs against fake servers on loopback.
    /// </summary>
    [TestClass]
    [DoNotParallelize]
    public class SharedAddressTests
    {
        [TestMethod]
        public void ListingTheSharesOfOneServerDoesNotUseTheConnectionToAnother()
        {
            using var first = new FakeSmbServer();
            using var second = new FakeSmbServer();
            ListShares(first);
            // Afterwards, the connection to the second server is the newest one to this address.
            ListShares(second);
            int requestsToFirst = first.Requests;
            int requestsToSecond = second.Requests;

            ListShares(first);

            Assert.AreEqual(requestsToSecond, second.Requests, "The second server got requests meant for the first one.");
            Assert.IsTrue(first.Requests > requestsToFirst, "The first server got no request.");
        }

        private static void ListShares(FakeSmbServer server)
        {
            // The fake servers refuse the listing itself. What counts is which server is asked.
            Assert.ThrowsException<SmbAuthException>(
                () => new SmbFile($"smb://127.0.0.1:{server.Port}/", new NtlmPasswordAuthentication("", "user", "password")).ListFiles());
        }

        /// <summary>Accepts every user and share, and refuses everything after that with "access denied".</summary>
        private sealed class FakeSmbServer : IDisposable
        {
            private const int HeaderLength = 4 + 32;

            private readonly TcpListener _listener = new TcpListener(IPAddress.Loopback, 0);
            private int _requests;

            public FakeSmbServer()
            {
                _listener.Start();
                Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
                StartThread(() =>
                {
                    while (true)
                    {
                        Socket client = _listener.AcceptSocket();
                        StartThread(() => Serve(client));
                    }
                });
            }

            public int Port { get; }

            public int Requests => Volatile.Read(ref _requests);

            public void Dispose() => _listener.Stop();

            private static void StartThread(Action action)
            {
                new Thread(() =>
                {
                    try
                    {
                        action();
                    }
                    catch (Exception e) when (e is SocketException || e is InvalidOperationException)
                    {
                        // The listener has been stopped or the client has closed the connection.
                    }
                })
                { IsBackground = true }.Start();
            }

            private void Serve(Socket client)
            {
                using (client)
                {
                    var request = new byte[0x10000];
                    while (Receive(client, request, 0, 4) && Receive(client, request, 4, (request[2] << 8) | request[3]))
                    {
                        Interlocked.Increment(ref _requests);
                        client.Send(Answer(request));
                    }
                }
            }

            private static bool Receive(Socket client, byte[] buffer, int offset, int count)
            {
                while (count > 0)
                {
                    int received = client.Receive(buffer, offset, count, SocketFlags.None);
                    if (received == 0)
                    {
                        return false;
                    }
                    offset += received;
                    count -= received;
                }
                return true;
            }

            private static byte[] Answer(byte[] request)
            {
                const int negotiate = 0x72, sessionSetup = 0x73, treeConnect = 0x75;
                switch (request[8])
                {
                    case negotiate:
                        var words = new byte[34];
                        words[2] = 3;                                       // user security, encrypted passwords
                        words[3] = 10;                                      // requests in parallel
                        words[5] = 1;                                       // virtual circuits
                        BitConverter.GetBytes(16644).CopyTo(words, 7);      // buffer size
                        BitConverter.GetBytes(0x5C).CopyTo(words, 19);      // capabilities, no extended security
                        words[33] = 8;                                      // length of the challenge
                        return Message(request, 0, words, new byte[8]);
                    case sessionSetup:
                        return Message(request, 0, new byte[] { 0xFF, 0, 0, 0, 0, 0 }, new byte[10]);
                    case treeConnect:
                        return Message(request, 0, new byte[] { 0xFF, 0, 0, 0, 0, 0 }, new byte[] { (byte)'I', (byte)'P', (byte)'C', 0, 0, 0 });
                    default:
                        return Message(request, 0xC0000022, Array.Empty<byte>(), Array.Empty<byte>());
                }
            }

            private static byte[] Message(byte[] request, uint status, byte[] words, byte[] data)
            {
                var message = new byte[HeaderLength + 1 + words.Length + 2 + data.Length];
                Array.Copy(request, message, HeaderLength);
                message[2] = 0;
                message[3] = (byte)(message.Length - 4);
                BitConverter.GetBytes(status).CopyTo(message, 9);
                message[13] = 0x88;                                         // flags: response
                message[28] = 1;                                            // tree id
                message[32] = 1;                                            // user id
                message[HeaderLength] = (byte)(words.Length / 2);
                words.CopyTo(message, HeaderLength + 1);
                BitConverter.GetBytes((ushort)data.Length).CopyTo(message, HeaderLength + 1 + words.Length);
                data.CopyTo(message, HeaderLength + 3 + words.Length);
                return message;
            }
        }
    }
}
