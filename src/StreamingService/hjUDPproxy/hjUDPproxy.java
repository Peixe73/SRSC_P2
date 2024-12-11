package StreamingService.hjUDPproxy;

/* hjUDPproxy, for use in 2024
 */

import java.io.FileInputStream;
import java.io.InputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.MulticastSocket;
import java.net.InetSocketAddress;
import java.net.InetAddress;
import java.net.SocketAddress;
import java.util.Arrays;
import java.util.Properties;
import java.util.Set;
import java.util.stream.Collectors;

import javax.sound.midi.SysexMessage;

import SHPPhase1.Client.ClientSHPPhase1;
import SHPPhase2.Client.ClientSHPPhase2;
import SecureTransmission.DSTPMulticastSocket;
import SecureTransmission.DSTPSocket;

class hjUDPproxy {
    public static void main(String[] args) throws Exception {
        if (args.length != 7) {
            System.out.println(args.length);
            /*
            System.out.println("Use: hjUDPproxy <endpoint1> <endpoint2>");
            System.out.println("<endpoint1>: endpoint for receiving stream");
            System.out.println("<endpoint2>: endpoint of media player");

            System.out.println("Ex: hjUDPproxy 224.2.2.2:9000  127.0.0.1:8888");
            System.out.println("Ex: hjUDPproxy 127.0.0.1:10000 127.0.0.1:8888");
            */
            System.exit(0);
        }

        String username = args[0]; 
        String password = args[1];
        String server = args[2];
        String tcpPort = args[3];
        String movie = args[4];
        String udpPort = args[5];
        String destinations = args[6];
        ClientSHPPhase2 client = new ClientSHPPhase2(username, password, server, Integer.parseInt(tcpPort), movie, udpPort);
        //String remote = args[0]; // receive mediastream from this rmote endpoint
        //String destinations = args[1]; // resend mediastream to this destination endpoint

        //SocketAddress inSocketAddress = parseSocketAddress(remote);
        SocketAddress inSocketAddress = parseSocketAddress(udpPort);
        
        Set<SocketAddress> outSocketAddressSet = Arrays.stream(destinations.split(",")).map(s -> parseSocketAddress(s))
                .collect(Collectors.toSet());

        // Manage this according to your required setup, namely
        // if you want to use unicast or multicast channels

        // If listen a remote unicast server try the remote config
        // uncomment the following line

        // para unicast
        DSTPSocket inSocket = new DSTPSocket(client.getCryptoConfig(), inSocketAddress);

        // para multicast
        /*
         * String[] inAdrString = args[0].split(":");
         * InetSocketAddress inAddr = new InetSocketAddress( inAdrString[0]
         * ,Integer.parseInt(inAdrString[1]));
         * DSTPMulticastSocket inSocket = new DSTPMulticastSocket(true,
         * inAddr.getPort(), inAddr.getAddress());
         * inSocket.joinGroup();
         */

        int countframes = 0;
        DatagramSocket outSocket = new DatagramSocket();
        while (true) {
            byte[] buffer = new byte[5000];
            DatagramPacket inPacket = new DatagramPacket(buffer, buffer.length); // meu
            // If listen a remote unicast server
            // uncomment the following line

            // for unicast
            inSocket.receiveSecure(inPacket); // if remote is unicast

            // for mulitcast
            // inSocket.receiveSecure(inPacket);

            // If listen a remote multcast server
            // uncomment the following line

            // .receive(inPacket); // if remote is multicast
            // Just for debug...
            // countframes++;
            // System.out.println(":"+countframes); // debug
            // System.out.print(":"); // debug
            for (SocketAddress outSocketAddress : outSocketAddressSet) {
                outSocket.send(new DatagramPacket(buffer, 1316, outSocketAddress));
            }
        }
    }

    private static InetSocketAddress parseSocketAddress(String socketAddress) {
        String[] split = socketAddress.split(":");
        String host = split[0];
        int port = Integer.parseInt(split[1]);
        return new InetSocketAddress(host, port);
    }
}
