package SecureTransmission;

import java.net.*;
import java.util.Map;

import SecureTransmission.DSTPSocket;


public class DSTPMulticastSocket extends DSTPSocket {

    private MulticastSocket multicastSocket;
    private InetAddress groupAddress;

    // Constructor for Multicast with specific port and multicast address
    public DSTPMulticastSocket(Map<String, String> cryptoConfig, boolean isReceiver,int port, InetAddress multicastGroup) throws Exception {
        super(cryptoConfig);
		if (isReceiver)	{
			multicastSocket = new MulticastSocket(port);
		} else {
			multicastSocket = new MulticastSocket();
		}
        this.groupAddress = multicastGroup;
    }

    // Join the multicast group
    public void joinGroup() throws Exception {
        multicastSocket.joinGroup(groupAddress);
    }

    // Leave the multicast group
    public void leaveGroup() throws Exception {
        multicastSocket.leaveGroup(groupAddress);
    }

    // Send multicast message securely
    public void sendSecure(DatagramPacket packet) throws Exception {
        // Encrypt and HMAC the message using the sendSecure method
        super.sendSecure(packet);
    }

    // Receive a secure multicast message
    public void receiveSecure(DatagramPacket packet) throws Exception {
        multicastSocket.receive(packet);  // Receive the multicast packet
		receiveSecureMulticast(packet);
    }

}