package TFTP.TFTPServer.src;

import java.net.*;
import java.io.*;
import java.util.*;

import SHPPhase1.Server.ServerSHPPhase1;
import SHPPhase2.Server.ServerSHPPhase2;
import SecureTransmission.DSTPSocket;
import TFTP.TFTPServer.src.TFTPpacket;

public class TFTPServer {

	public static void main(String argv[]) throws Exception {
		try {
			//use port 6973
			ServerSHPPhase2 server = new ServerSHPPhase2(Integer.parseInt(argv[0]));
			SocketAddress sa = new InetSocketAddress(6973);
			DSTPSocket sock = new DSTPSocket(server.getCryptoConfig(), sa);
			System.out.println("Server Ready.  Port:  " + sock.getLocalPort());

			// Listen for requests
			while (true) {
				TFTPpacket in = TFTPpacket.receive(sock);
				// receive read request
				if (in instanceof TFTPread) {
					System.out.println("Read Request from " + in.getAddress());
					TFTPserverRRQ r = new TFTPserverRRQ((TFTPread) in, server.getCryptoConfig());
				}
				// receive write request
				else if (in instanceof TFTPwrite) {
					System.out.println("Write Request from " + in.getAddress());
					TFTPserverWRQ w = new TFTPserverWRQ((TFTPwrite) in, server.getCryptoConfig());
				}
			}
		} catch (SocketException e) {
			System.out.println("Server terminated(SocketException) " + e.getMessage());
		} catch (TftpException e) {
			System.out.println("Server terminated(TftpException)" + e.getMessage());
		} catch (IOException e) {
			System.out.println("Server terminated(IOException)" + e.getMessage());
		}
	}
}