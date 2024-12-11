package StreamingService.hjStreamServer;

/*
* hjStreamServer.java 
* Streaming server: emitter of video streams (movies)
* Can send in unicast or multicast IP for client listeners
* that can play in real time the transmitted movies
*/

import java.io.*;
import java.net.*;

import SHPPhase1.Server.ServerSHPPhase1;
import SHPPhase2.Server.ServerSHPPhase2;
import SecureTransmission.DSTPMulticastSocket;
import SecureTransmission.DSTPSocket;

class hjStreamServer {

	static public void main(String[] args) throws Exception {
		if (args.length != 0)
		{
			/*
			System.out.println("Use: hjStramSrver <movie> <ip-multicast-address> <port>");
			System.out.println("Ex: hjStreamSrver  <movie> 224.2.2.2 9000 ");
			System.out.println(" or: hjStreamSrver  <movie> <ip-unicast-address> <port>");
			System.out.println("Ex: hjStreamSrver  <movie> 127.0.0.1 10000");
			*/
			System.exit(-1);
		}

		ServerSHPPhase2 server = new ServerSHPPhase2(9000);
		//server.getConfig();

		int size;
		int count = 0;
		long time;
		DataInputStream g = new DataInputStream(new FileInputStream(server.getFilename()));
		byte[] buff = new byte[4 * 1024];
		InetSocketAddress addr = new InetSocketAddress(server.getHostName(), server.getIpAddress());
		
		// para unicast
		DSTPSocket s = new DSTPSocket(server.getCryptoConfig());

		// para multicast
		//DSTPMulticastSocket s = new DSTPMulticastSocket(false, addr.getPort(), addr.getAddress());

		DatagramPacket p = new DatagramPacket(buff, buff.length, addr);
		long t0 = System.nanoTime(); // tempo de referencia
		long q0 = 0;

		while (g.available() > 0) {
			size = g.readShort();
			time = g.readLong();
			if (count == 0)
				q0 = time; // tempo de referencia no stream
			count += 1;
			g.readFully(buff, 0, size); // used to be size
			p.setData(buff, 0, size);
			p.setSocketAddress(addr);
			long t = System.nanoTime();
			Thread.sleep(Math.max(0, ((time - q0) - (t - t0)) / 1000000));
			s.sendSecure(p);
			//System.out.print( "." );
		}

		System.out.println("\nEND ! packets with frames sent: " + count);
	}

}
