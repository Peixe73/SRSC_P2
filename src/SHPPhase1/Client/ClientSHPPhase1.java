package SHPPhase1.Client;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

public class ClientSHPPhase1 {

	public ClientSHPPhase1() {
		try {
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

	public static byte[] generateMessageType3(
            String request, String userID, byte[] nonce3Plus1, byte[] nonce4, int udpPort,
            String password, PrivateKey clientPrivateKey, SecretKey hmacKey) throws Exception {

        // Step 1: Combine plaintext data
        ByteArrayOutputStream plaintextStream = new ByteArrayOutputStream();
        plaintextStream.write(request.getBytes("UTF-8"));
        plaintextStream.write(userID.getBytes("UTF-8"));
        plaintextStream.write(nonce3Plus1);
        plaintextStream.write(nonce4);
        plaintextStream.write(ByteBuffer.allocate(4).putInt(udpPort).array());
        byte[] plaintext = plaintextStream.toByteArray();

        // Step 2: Password-Based Encryption (PBE)
        byte[] salt = generateRandomSalt(); // 16 bytes
        Cipher pbeCipher = createPBECipher(password, salt, Cipher.ENCRYPT_MODE);
        byte[] encryptedData = pbeCipher.doFinal(plaintext);

        // Step 3: Create digital signature
        Signature signature = Signature.getInstance("SHA256withECDSA");
        signature.initSign(clientPrivateKey);
        signature.update(plaintext);
        byte[] digitalSignature = signature.sign();

        // Step 4: Compute HMAC
        Mac hmac = Mac.getInstance("HmacSHA256");
        hmac.init(hmacKey);
        byte[] hmacValue = hmac.doFinal(plaintext);

        // Step 5: Combine everything into the message
        ByteArrayOutputStream messageStream = new ByteArrayOutputStream();
        messageStream.write(encryptedData); // PBEH(password), Salt
        messageStream.write(salt);         // Salt for PBE
        messageStream.write(digitalSignature); // DigitalSig
        messageStream.write(hmacValue);    // HMACkmac
        return messageStream.toByteArray();
    }

    private static byte[] generateRandomSalt() {
        SecureRandom random = new SecureRandom();
        byte[] salt = new byte[16]; // 128 bits
        random.nextBytes(salt);
        return salt;
    }

    private static Cipher createPBECipher(String password, byte[] salt, int mode) throws Exception {
        PBEKeySpec pbeKeySpec = new PBEKeySpec(password.toCharArray(), salt, 10000, 256);
        SecretKeyFactory keyFactory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        SecretKey pbeKey = keyFactory.generateSecret(pbeKeySpec);

        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(mode, new SecretKeySpec(pbeKey.getEncoded(), "AES"), new IvParameterSpec(new byte[16]));
        return cipher;
    }

	public static void processMessageType4(
        byte[] receivedMessage, PrivateKey clientPrivateKey, PublicKey serverPublicKey, SecretKey hmacKey)
        throws Exception {

		ByteBuffer buffer = ByteBuffer.wrap(receivedMessage);

		// Step 1: Extract components
		byte[] encryptedData = new byte[];
		buffer.get(encryptedData);

		byte[] digitalSignature = new byte[];
		buffer.get(digitalSignature);

		byte[] hmacValue = new byte[];
		buffer.get(hmacValue);

		// Step 2: Verify HMAC
		Mac hmac = Mac.getInstance("HmacSHA256");
		hmac.init(hmacKey);
		byte[] calculatedHmac = hmac.doFinal(encryptedData);
		if (!MessageDigest.isEqual(hmacValue, calculatedHmac)) {
			throw new SecurityException("HMAC verification failed");
		}

		// Step 3: Decrypt data
		Cipher cipher = Cipher.getInstance("ECIES");
		cipher.init(Cipher.DECRYPT_MODE, clientPrivateKey);
		byte[] decryptedData = cipher.doFinal(encryptedData);

		ByteBuffer decryptedBuffer = ByteBuffer.wrap(decryptedData);
		// Extract data fields from decrypted buffer (e.g., request-confirmation, Nonce4+1, Nonce5, cryptoConfig)

		// Step 4: Verify Digital Signature
		Signature signature = Signature.getInstance("SHA256withECDSA");
		signature.initVerify(serverPublicKey);
		// Use the same data format sent by the server to verify
		byte[] signedData = /* Combine request-confirmation, userID, Nonce3+1, Nonce4, cryptoConfig */;
		signature.update(signedData);
		if (!signature.verify(digitalSignature)) {
			throw new SecurityException("Digital signature verification failed");
		}

		System.out.println("Message Type 4 processed successfully.");
	}
}
