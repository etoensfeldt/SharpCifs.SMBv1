// SocketEx.cs implementation by J. Arturo <webmaster at komodosoft dot net>
//  
// This library is free software; you can redistribute it and/or
// modify it under the terms of the GNU Lesser General Public
// License as published by the Free Software Foundation; either
// version 2.1 of the License, or (at your option) any later version.
// 
// This library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
// Lesser General Public License for more details.
// 
// You should have received a copy of the GNU Lesser General Public
// License along with this library; if not, write to the Free Software
// Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;

namespace SharpCifs.Util.Sharpen
{
    /// <summary>
    /// Extended Socket
    /// </summary>
    /// <remarks>
    /// System.Net.Scokets.Socket
    /// https://docs.microsoft.com/ja-jp/dotnet/api/system.net.sockets.socket?view=netcore-1.1
    /// </remarks>
    public class SocketEx : Socket
    {
        private int _soTimeOut = -1;

        public int SoTimeOut
        {
            get
            {
                return _soTimeOut;
            }

            set
            {
                if (value > 0)
                {
                    _soTimeOut = value;
                }
                else
                {
                    _soTimeOut = -1;
                }

            }
        }

        public SocketEx(AddressFamily addressFamily, 
                        SocketType socketType, 
                        ProtocolType protocolType)
            : base(addressFamily, socketType, protocolType)
        {
        }

        // Connect, Receive and Send block only the calling thread. The completions of the asynchronous
        // socket API run on the thread pool: once the callers occupy the pool, they never arrive.
        public void Connect(IPEndPoint endPoint, int timeOut)
        {
            try
            {
                Blocking = false;
                try
                {
                    Connect(endPoint);
                }
                catch (SocketException e) when (e.SocketErrorCode == SocketError.WouldBlock
                                                || e.SocketErrorCode == SocketError.InProgress
                                                || e.SocketErrorCode == SocketError.IOPending)
                {
                    var connected = new List<Socket> { this };
                    var failed = new List<Socket> { this };
                    Select(null, connected, failed, ToMicroseconds(timeOut));

                    if (connected.Count == 0
                        || (int)GetSocketOption(SocketOptionLevel.Socket, SocketOptionName.Error) != 0)
                    {
                        throw new ConnectException("Can't connect to end point.");
                    }
                }
                Blocking = true;
            }
            catch (SocketException)
            {
                throw new ConnectException("Can't connect to end point.");
            }
        }

        private static int ToMicroseconds(int milliseconds)
        {
            return milliseconds > 0
                ? (int)Math.Min(milliseconds * 1000L, int.MaxValue)
                : -1;
        }

        public void Bind2(EndPoint ep)
        {
            if (ep == null)
                Bind(new IPEndPoint(IPAddress.Any, 0));
            else
                Bind(ep);
        }


        public int Receive(byte[] buffer, int offset, int count)
        {
            try
            {
                if (!Poll(ToMicroseconds(_soTimeOut), SelectMode.SelectRead))
                {
                    throw new TimeoutException("No data received.");
                }
                return Receive(buffer, offset, count, SocketFlags.None);
            }
            catch (SocketException e)
            {
                throw new IOException("Connection lost while receiving: " + e.Message, e);
            }
        }

        public void Send(byte[] buffer, int offset, int length, EndPoint destination = null)
        {
            try
            {
                SendTimeout = _soTimeOut;
                if (destination != null)
                {
                    SendTo(buffer, offset, length, SocketFlags.None, destination);
                    return;
                }

                int sent = 0;
                while (sent < length)
                {
                    sent += Send(buffer, offset + sent, length - sent, SocketFlags.None);
                }
            }
            catch (SocketException e)
            {
                throw new IOException("Connection lost while sending: " + e.Message, e);
            }
        }

        public InputStream GetInputStream()
        {
            return new NetworkStream(this);
        }

        public OutputStream GetOutputStream()
        {
            return new NetworkStream(this);
        }

    }
}
