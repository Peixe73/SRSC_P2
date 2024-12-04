package TestMulticast;

import java.net.*;
import java.io.*;
import java.util.*;

import SecureTransmission.DSTPMulticastSocket;

public class MulticastReceiver {
	
    public static void main(String[] args ) throws Exception {
	    if( args.length != 2 ) {
		System.err.println("usage: java MulticastReceiver grupo_multicast porto") ;
		System.exit(0) ;
	    }
 
    int port = Integer.parseInt( args[1]) ;
    InetAddress group = InetAddress.getByName( args[0] ) ;

    if( !group.isMulticastAddress() ) {
	System.err.println("Multicast address required...") ;
	System.exit(0) ;
    }

    Map<String, String> cryptoConfig = new HashMap<>();

	DSTPMulticastSocket rs = new DSTPMulticastSocket(cryptoConfig ,true, port, group);

    rs.joinGroup();

    DatagramPacket p = new DatagramPacket( new byte[65536], 65536 ) ;
    String recvmsg;
	
    do {

        p.setLength(65536); // resize with max size
		rs.receiveSecure(p);
        recvmsg =  new String( p.getData(), 0, p.getLength() ) ;

		System.out.println("Msg recebida: "+ recvmsg  ) ;
    } while(!recvmsg.equals("fim!")) ;

    // rs.leave if you want leave from the multicast group ...
    rs.close();
	    
    }
}
