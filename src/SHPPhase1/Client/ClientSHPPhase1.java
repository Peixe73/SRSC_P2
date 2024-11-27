package SHPPhase1.Client;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.net.Socket;

public class ClientSHPPhase1 {

	public ClientSHPPhase1() {
		// Step 1: Connect to the server
        Socket serverSocket = new Socket(serverHost, tcpPort);
        DataInputStream in = new DataInputStream(serverSocket.getInputStream());
        DataOutputStream out = new DataOutputStream(serverSocket.getOutputStream());

        // Step 2: Send Message 1 (userID)
        out.writeUTF(userID);

        // Step 3: Process Message 2 (Receive Nonces)
        byte[] Nonce1 = in.readNBytes(16);
        byte[] Nonce2 = in.readNBytes(16);
        byte[] Nonce3 = in.readNBytes(16);

        // Step 4: Send Message 3 (PBE, Signature, HMAC)
        byte[] encryptedPassword = passwordBasedEncryption(password, Nonce3);
        byte[] signature = signData(encryptedPassword);
        byte[] hmac = computeHMAC(encryptedPassword);
        out.write(encryptedPassword);
        out.write(signature);
        out.write(hmac);

        // Step 5: Process Message 4
        byte[] encryptedConfig = in.readNBytes(256); // Adjust size as needed
        byte[] config = decryptWithPrivateKey(encryptedConfig, loadClientPrivateKey());
        if (!verifySignature(config)) {
            throw new SecurityException("Server signature verification failed.");
        }

        // Step 6: Send Message 5 (Acknowledgment)
        byte[] acknowledgment = createAcknowledgment(config);
        out.write(acknowledgment);

        System.out.println("Handshake completed successfully.");

    } catch (Exception e) {
        e.printStackTrace();
    }
	}
}
