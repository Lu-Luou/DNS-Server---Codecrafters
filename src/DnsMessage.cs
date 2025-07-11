using System;
using System.Data.Common;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace codecrafters_dns_server.src
{
    class DnsMessage
    {
        public byte[] Message { get; set; }
        static readonly int HeaderSize = 12; // Size of the DNS header in bytes
        ushort id;
        bool qr;
        byte opCode;
        bool aa;
        bool tc;
        bool rd;
        bool ra;
        byte z;
        byte rCode;
        ushort qdCount;
        ushort anCount;
        ushort nsCount;
        ushort arCount;

        public DnsMessage(byte[] message)
        {
            Message = message ?? throw new ArgumentNullException(nameof(message), "Message cannot be null");

            ParseHeader();
        }

        private void ParseHeader()
        {
            if (Message.Length < HeaderSize)
            {
                throw new ArgumentException("DNS message is too short to contain a valid header.");
            }

            // Extract the header fields - DNS uses network byte order (big-endian)
            if (BitConverter.IsLittleEndian)
            {
                // Convert from network byte order (big-endian) to little-endian
                id = (ushort)((Message[0] << 8) | Message[1]);
                qdCount = (ushort)((Message[4] << 8) | Message[5]);
                anCount = (ushort)((Message[6] << 8) | Message[7]);
                nsCount = (ushort)((Message[8] << 8) | Message[9]);
                arCount = (ushort)((Message[10] << 8) | Message[11]);
            }
            else
            {
                id = BitConverter.ToUInt16(Message, 0);
                qdCount = BitConverter.ToUInt16(Message, 4);
                anCount = BitConverter.ToUInt16(Message, 6);
                nsCount = BitConverter.ToUInt16(Message, 8);
                arCount = BitConverter.ToUInt16(Message, 10);
            }

            qr = (Message[2] & 0x80) != 0;
            opCode = (byte)((Message[2] & 0x78) >> 3);
            aa = (Message[2] & 0x04) != 0;
            tc = (Message[2] & 0x02) != 0;
            rd = (Message[2] & 0x01) != 0;
            ra = (Message[3] & 0x80) != 0;
            z = (byte)((Message[3] & 0x70) >> 4);
            rCode = (byte)(Message[3] & 0x0F);
        }

        private byte[] ExtractQuestion()
        {
            if (Message.Length <= HeaderSize || qdCount == 0)
            {
                return new byte[0];
            }

            // Calculate the length of the question section
            int questionStart = HeaderSize;
            int questionEnd = questionStart;

            for (int i = 0; i < qdCount; i++)
            {
                // Skip the domain name (find the null terminator)
                while (questionEnd < Message.Length && Message[questionEnd] != 0)
                {
                    questionEnd++;
                }
                questionEnd++; // Skip the null terminator

                // Skip QTYPE (2 bytes) and QCLASS (2 bytes)
                questionEnd += 4;

                if (questionEnd > Message.Length)
                {
                    break;
                }
            }

            int questionLength = questionEnd - questionStart;
            if (questionLength > Message.Length - HeaderSize)
            {
                questionLength = Message.Length - HeaderSize;
            }

            byte[] questionSection = new byte[questionLength];
            Array.Copy(Message, questionStart, questionSection, 0, questionLength);
            return questionSection;
        }

        public byte[] GetResponse()
        {
            byte[] questionSection = ExtractQuestion();
            
            // Response message: header + question section
            byte[] response = new byte[HeaderSize + questionSection.Length];

            // Set the ID (copy from original query)
            if (BitConverter.IsLittleEndian)
            {
                response[0] = (byte)(id & 0xFF);
                response[1] = (byte)(id >> 8);
            }
            else
            {
                BitConverter.GetBytes(id).CopyTo(response, 0);
            }

            // Set the flags - this is a RESPONSE (QR=1)
            response[2] = (byte)(0x80 | (opCode << 3) | (aa ? 0x04 : 0) | (tc ? 0x02 : 0) | (rd ? 0x01 : 0));
            response[3] = (byte)((ra ? 0x80 : 0) | (z << 4) | rCode);

            // Set question count (copy from original query)
            if (BitConverter.IsLittleEndian)
            {
                response[4] = (byte)(qdCount & 0xFF);
                response[5] = (byte)(qdCount >> 8);
            }
            else
            {
                BitConverter.GetBytes(qdCount).CopyTo(response, 4);
            }

            // Set answer count to 0 (no answers provided)
            response[6] = 0x00;
            response[7] = 0x00;

            // Set authority and additional counts to 0
            response[8] = 0x00;  // nsCount
            response[9] = 0x00;
            response[10] = 0x00; // arCount
            response[11] = 0x00;

            Array.Copy(questionSection, 0, response, HeaderSize, questionSection.Length);

            return response;
        }
    }
}