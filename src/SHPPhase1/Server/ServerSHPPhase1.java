package SHPPhase1.Server;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileNotFoundException;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Scanner;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

import SHPPhase1.Server.UserDatabase.User;

public class ServerSHPPhase1 {
	
	public ServerSHPPhase1(int tcpPort) {
		try {
        // Step 1: Accept a TCP connection
		ServerSocket serverSocket = new ServerSocket(tcpPort);
        Socket clientSocket = serverSocket.accept();
        DataInputStream in = new DataInputStream(clientSocket.getInputStream());
        DataOutputStream out = new DataOutputStream(clientSocket.getOutputStream());

        // Step 2: Process Message 1 (Receive userID)
        String userID = in.readUTF();
        System.out.println("Received userID: " + userID);

        // Validate userID against database
        UserDatabase userDB = new UserDatabase();
        User user = userDB.getUser(userID);
        if (user == null) {
            //out.writeUTF("Invalid userID");
			System.out.println("Invalid userID: " + userID);
        }
		else {
            //out.writeUTF("Valid userID: " + userID);
			System.out.println("Valid userID: " + userID);
        }

        // Step 3: Send Message 2 (Server Nonces)
        byte[] Nonce1 = SecureRandom.getSeed(16);
        byte[] Nonce2 = SecureRandom.getSeed(16);
        byte[] Nonce3 = SecureRandom.getSeed(16);
        out.write(Nonce1);
        out.write(Nonce2);
        out.write(Nonce3);
		out.flush();

        // Step 4: Process Message 3
        byte[] encryptedData = in.readAllBytes(); // Adjust size as needed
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

    	} catch (Exception e) {
        	e.printStackTrace();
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

	public static void processMessageType3(
        byte[] receivedMessage, String password, PublicKey clientPublicKey, SecretKey hmacKey)
        throws Exception {

		ByteBuffer buffer = ByteBuffer.wrap(receivedMessage);

		// Step 1: Extract components
		byte[] encryptedData = new byte[/* encrypted data size */];
		buffer.get(encryptedData);

		byte[] salt = new byte[16]; // Salt is 16 bytes
		buffer.get(salt);

		byte[] digitalSignature = new byte[/* signature size */];
		buffer.get(digitalSignature);

		byte[] hmacValue = new byte[/* HMAC size */];
		buffer.get(hmacValue);

		// Step 2: Decrypt data using PBE
		Cipher pbeCipher = createPBECipher(password, salt, Cipher.DECRYPT_MODE);
		byte[] decryptedData = pbeCipher.doFinal(encryptedData);

		ByteBuffer decryptedBuffer = ByteBuffer.wrap(decryptedData);
		// Extract data fields (request, userID, Nonce3+1, Nonce4, udp_port)

		// Step 3: Verify digital signature
		Signature signature = Signature.getInstance("SHA256withECDSA");
		signature.initVerify(clientPublicKey);
		signature.update(decryptedData);
		if (!signature.verify(digitalSignature)) {
			throw new SecurityException("Digital signature verification failed!");
		}

		// Step 4: Verify HMAC
		Mac hmac = Mac.getInstance("HmacSHA256");
		hmac.init(hmacKey);
		byte[] calculatedHmac = hmac.doFinal(decryptedData);
		if (!MessageDigest.isEqual(hmacValue, calculatedHmac)) {
			throw new SecurityException("HMAC verification failed!");
		}

		System.out.println("Message Type 3 processed successfully.");
	}

	private static Cipher createPBECipher(String password, byte[] salt, int mode) throws Exception {
		PBEKeySpec pbeKeySpec = new PBEKeySpec(password.toCharArray(), salt, 10000, 256);
		SecretKeyFactory keyFactory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
		SecretKey pbeKey = keyFactory.generateSecret(pbeKeySpec);

		Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
		cipher.init(mode, new SecretKeySpec(pbeKey.getEncoded(), "AES"), new IvParameterSpec(new byte[16]));
		return cipher;
	}

	public static byte[] generateMessageType4(
            String requestConfirmation, String userID, byte[] nonce3Plus1, byte[] nonce4, byte[] cryptoConfig,
            PrivateKey serverPrivateKey, PublicKey clientPublicKey, SecretKey hmacKey) throws Exception {

        // Step 1: Prepare data for encryption
        ByteArrayOutputStream dataToEncryptStream = new ByteArrayOutputStream();
        dataToEncryptStream.write(requestConfirmation.getBytes("UTF-8"));
        dataToEncryptStream.write(nonce4); // Nonce4+1 will be added after increment
        dataToEncryptStream.write(nonce4); // Placeholder for Nonce4 + 1
        dataToEncryptStream.write(cryptoConfig);
        byte[] dataToEncrypt = dataToEncryptStream.toByteArray();

        // Encrypt using client's public key (ECC encryption)
        Cipher cipher = Cipher.getInstance("ECIES");
        cipher.init(Cipher.ENCRYPT_MODE, clientPublicKey);
        byte[] encryptedData = cipher.doFinal(dataToEncrypt);

        // Step 2: Sign the required data
        ByteArrayOutputStream dataToSignStream = new ByteArrayOutputStream();
        dataToSignStream.write(requestConfirmation.getBytes("UTF-8"));
        dataToSignStream.write(userID.getBytes("UTF-8"));
        dataToSignStream.write(nonce3Plus1);
        dataToSignStream.write(nonce4);
        dataToSignStream.write(cryptoConfig);
        byte[] dataToSign = dataToSignStream.toByteArray();

        Signature signature = Signature.getInstance("SHA256withECDSA");
        signature.initSign(serverPrivateKey);
        signature.update(dataToSign);
        byte[] digitalSignature = signature.sign();

        // Step 3: Generate HMAC for integrity
        Mac hmac = Mac.getInstance("HmacSHA256");
        hmac.init(hmacKey);
        byte[] hmacValue = hmac.doFinal(dataToEncrypt);

        // Step 4: Construct final message
        ByteArrayOutputStream messageStream = new ByteArrayOutputStream();
        messageStream.write(encryptedData); // Ekpubclient
        messageStream.write(digitalSignature); // DigitalSig
        messageStream.write(hmacValue); // HMACkmac
        return messageStream.toByteArray();
    }

	public static PublicKey getPublicKey(String publicKeyString) throws Exception {
        byte[] publicKeyBytes = Base64.getDecoder().decode(publicKeyString);
        X509EncodedKeySpec keySpec = new X509EncodedKeySpec(publicKeyBytes);
        KeyFactory keyFactory = KeyFactory.getInstance("EC");
        return keyFactory.generatePublic(keySpec);
    }

	public static PrivateKey getPrivateKey(String privateKeyString) throws Exception {
        byte[] privateKeyBytes = Base64.getDecoder().decode(privateKeyString);
        PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(privateKeyBytes);
        KeyFactory keyFactory = KeyFactory.getInstance("EC");
        return keyFactory.generatePrivate(keySpec);
    }

	public static SecretKey deriveHMACKey(String password, byte[] salt) throws Exception {
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, 10000, 256); // 256-bit key
        SecretKey tmp = factory.generateSecret(spec);
        return new SecretKeySpec(tmp.getEncoded(), "HmacSHA256");
    }
}
