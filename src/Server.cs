using System;
using System.Net;
using System.Net.Sockets;
using System.Text;
using codecrafters_dns_server.src;

Console.WriteLine("Logs from your program will appear here!");


IPAddress ipAddress = IPAddress.Parse("127.0.0.1");
int port = 2053;

IPEndPoint udpEndPoint = new IPEndPoint(ipAddress, port);

UdpClient udpClient = new UdpClient(udpEndPoint);

while (true)
{
    // Receive data
    IPEndPoint sourceEndPoint = new IPEndPoint(IPAddress.Any, 0);
    byte[] receivedData = udpClient.Receive(ref sourceEndPoint);
    string receivedString = Encoding.ASCII.GetString(receivedData);

    Console.WriteLine($"Received {receivedData.Length} bytes from {sourceEndPoint}: {receivedString}");

    var message = new DnsMessage(receivedData);

    // Create a response
    byte[] response = message.GetResponse();

    udpClient.Send(response, response.Length, sourceEndPoint);
}

