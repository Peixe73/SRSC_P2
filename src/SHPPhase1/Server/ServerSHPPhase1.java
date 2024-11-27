package SHPPhase1.Server;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileNotFoundException;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.Map;
import java.util.Scanner;

public class ServerSHPPhase1 {
	
	public ServerSHPPhase1(ServerSocket serverSocket) {
		try {
        // Step 1: Accept a TCP connection
        Socket clientSocket = serverSocket.accept();
        DataInputStream in = new DataInputStream(clientSocket.getInputStream());
        DataOutputStream out = new DataOutputStream(clientSocket.getOutputStream());

        // Step 2: Process Message 1 (Receive userID)
        String userID = in.readUTF();
        System.out.println("Received userID: " + userID);

        // Validate userID against database
        UserDatabase userDB = new UserDatabase("userdatabase.txt");
        User user = userDB.getUser(userID);
        if (user == null) {
            out.writeUTF("Invalid userID");
            return false;
        }

        // Step 3: Send Message 2 (Server Nonces)
        byte[] Nonce1 = SecureRandom.getSeed(16);
        byte[] Nonce2 = SecureRandom.getSeed(16);
        byte[] Nonce3 = SecureRandom.getSeed(16);
        out.write(Nonce1);
        out.write(Nonce2);
        out.write(Nonce3);

        // Step 4: Process Message 3
        byte[] encryptedData = in.readNBytes(256); // Adjust size as needed
        // Decrypt and verify data using server cryptographic parameters
        // TODO: Validate PBE, ECDSA, and HMAC here

        // Step 5: Send Message 4
        byte[] cryptoConfig = getConfig();
        byte[] encryptedConfig = encryptWithClientPublicKey(cryptoConfig, user.getPublicKey());
        out.write(encryptedConfig);
        out.write(signData(encryptedConfig));

        // Step 6: Process Message 5
        byte[] acknowledgment = in.readNBytes(128); // Adjust size as needed
        // TODO: Validate acknowledgment

        System.out.println("Handshake completed successfully.");
        return true;

    } catch (Exception e) {
        e.printStackTrace();
        return false;
    }
	}

	private Map<String, String> getConfig() {
		// neste metodo tenho de gerar a chave, e guarda-la no ficheiro

		Map<String, String> config = new HashMap<>();
		File configFile = new File("SHPPhase1/Server/cyphersuite.conf");
		try {
			Scanner scanner = new Scanner(configFile);
			while (scanner.hasNextLine()) {
				String line = scanner.nextLine();
				String[] parts = line.split(":");
				config.put(parts[0].trim(), parts[1].trim());
			}
			scanner.close();

		} catch (FileNotFoundException e) {
			e.printStackTrace();
		}
		return config;
	}
}
