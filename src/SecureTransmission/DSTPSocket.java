package SecureTransmission;

import javax.crypto.Cipher;
import javax.crypto.Mac;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.util.Arrays;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Map;
import java.util.HashMap;
import java.util.Scanner;
import java.io.File;
import javax.crypto.spec.*;
import java.io.FileNotFoundException;
import java.net.SocketAddress;
import java.nio.ByteBuffer;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import java.security.Security;

public class DSTPSocket extends DatagramSocket {
	private Map<String, String> configMap;
	private SecretKeySpec encryptionKey;
	private SecretKeySpec hmacKey;
	private String integrity;
	private Cipher cipher;
	private Mac mac;
	private MessageDigest digest;
	private int sequenceNumber = 0; // Used to track message sequence
	private Map<Integer, Boolean> recvFrames;

	// Constructor to initialize DSTPSocket and cryptographic parameters
	public DSTPSocket(Map<String, String> cryptoConfig) throws Exception {
		constructor(cryptoConfig);
	}

	public DSTPSocket(Map<String, String> cryptoConfig, SocketAddress inAdr) throws Exception {
		super(inAdr);
		constructor(cryptoConfig);
	}

	private void constructor(Map<String, String> cryptoConfig) throws Exception {
		Security.addProvider(new BouncyCastleProvider());
		this.configMap = cryptoConfig;
		String encKey = configMap.get("SYMMETRIC_KEY");
		String encryptionAlgorithm = configMap.get("CONFIDENTIALITY");
		integrity = configMap.get("INTEGRITY");
		if (integrity.equals("HMAC")) {
			String macAlgorithm = configMap.get("MAC");
			String macKey = configMap.get("MACKEY");
			this.hmacKey = new SecretKeySpec(hexStringToByteArray(macKey), macAlgorithm);
			this.mac = Mac.getInstance(macAlgorithm);
			this.mac.init(hmacKey);
		} else if (integrity.equals("H")) {
			try {
				String HAlgorithm = configMap.get("H");
				digest = MessageDigest.getInstance(HAlgorithm);
			} catch (NoSuchAlgorithmException e) {
				throw new RuntimeException(e);
			}
		}
		this.encryptionKey = new SecretKeySpec(hexStringToByteArray(encKey), encryptionAlgorithm.split("/")[0]);
		this.cipher = Cipher.getInstance(encryptionAlgorithm, "BC");
		this.recvFrames = new HashMap<Integer, Boolean>();
	}

	// Secure send method
	public void sendSecure(DatagramPacket packet) throws Exception {
		// Get the data, address, and port from the packet
		byte[] message = packet.getData();
		InetAddress address = packet.getAddress();
		int port = packet.getPort();

		// Encrypt the message
		initCipher(true);
		byte[] encryptedMessage = cipher.doFinal(message);

		// Create the sequence number (4 bytes) and increment it
		byte[] sequenceBytes = intToByteArray(sequenceNumber++);

		// Combine the sequence number and the encrypted message
		byte[] toSend = new byte[sequenceBytes.length + encryptedMessage.length];
		System.arraycopy(sequenceBytes, 0, toSend, 0, sequenceBytes.length);
		System.arraycopy(encryptedMessage, 0, toSend, sequenceBytes.length, encryptedMessage.length);

		byte[] integrityData;
		if (integrity.equals("HMAC")) {
			// Generate HMAC for the combined message
			integrityData = mac.doFinal(toSend);
		} else if (integrity.equals("H")) {
			// Calculate hash using the configured hashing algorithm
			integrityData = digest.digest(toSend);
		} else {
			throw new IllegalArgumentException("Unknown integrity method.");
		}
		
		 // Append the integrity data (HMAC or hash) to the final packet
		 byte[] packetData = new byte[toSend.length + integrityData.length];
		 System.arraycopy(toSend, 0, packetData, 0, toSend.length);
		 System.arraycopy(integrityData, 0, packetData, toSend.length, integrityData.length);

		// Create a new DatagramPacket with the encrypted data, address, and port
		DatagramPacket securePacket = new DatagramPacket(packetData, packetData.length, address, port);

		// Send the secure packet
		super.send(securePacket);
	}

	// Secure receive method
	public void receiveSecure(DatagramPacket packet) throws Exception {
		super.receive(packet); // Receive the packet
		receiveSecureAux(packet);
	}

	public void receiveSecureMulticast(DatagramPacket packet) throws Exception {
		receiveSecureAux(packet);
	}

	private void receiveSecureAux(DatagramPacket packet) throws Exception {
		byte[] receivedData = packet.getData();
		int receivedLength = packet.getLength();

		// Extract the sequence number (4 bytes)
		byte[] receivedSeqNum = Arrays.copyOfRange(receivedData, 0, 4);
		int receivedSeqNumInt = byteArrayToInt(receivedSeqNum);

		if (!recvFrames.containsKey(receivedSeqNumInt)) {

			recvFrames.put(receivedSeqNumInt, true);
		
			int integrityLength = (integrity.equals("HMAC")) ? mac.getMacLength() : digest.getDigestLength();
       		byte[] receivedIntegrityData = Arrays.copyOfRange(receivedData, receivedLength - integrityLength, receivedLength);

			// Extract the encrypted message with sequence number
			byte[] encryptedMessageWithSeq = Arrays.copyOfRange(receivedData, 0, receivedLength - integrityLength);

			// Verify integrity based on the selected method
			byte[] calculatedIntegrityData;
			if (integrity.equals("HMAC")) {
				calculatedIntegrityData = mac.doFinal(encryptedMessageWithSeq);
			} else if (integrity.equals("H")) {
				calculatedIntegrityData = digest.digest(encryptedMessageWithSeq);
			} else {
				throw new IllegalArgumentException("Unknown integrity method.");
			}

			if (!Arrays.equals(receivedIntegrityData, calculatedIntegrityData)) {
				throw new SecurityException("Invalid H or HMAC: Message might have been tampered with.");
			}

			// Decrypt the message
			byte[] encryptedMessage = Arrays.copyOfRange(encryptedMessageWithSeq, 4, encryptedMessageWithSeq.length);
			initCipher(false);

			sequenceNumber++; // se houver falhas idk

			byte[] decryptedMessage = cipher.doFinal(encryptedMessage);

			// Copy the decrypted message back into the packet's buffer
			System.arraycopy(decryptedMessage, 0, packet.getData(), 0, decryptedMessage.length);
			packet.setLength(decryptedMessage.length);
		} else
			System.out.println("repeated packet");
	}

	// Helper method to convert int to byte array
	private byte[] intToByteArray(int value) {
		return new byte[] {
				(byte) (value >> 24),
				(byte) (value >> 16),
				(byte) (value >> 8),
				(byte) value
		};
	}

	// Helper method to convert byte array to int
	private int byteArrayToInt(byte[] b) {
		return (b[0] << 24) + ((b[1] & 0xFF) << 16) + ((b[2] & 0xFF) << 8) + (b[3] & 0xFF);
	}

	public static byte[] hexStringToByteArray(String hex) {
		int length = hex.length();
		byte[] byteArray = new byte[(length / 2)];

		for (int i = 0; i < length; i += 2) {
			byteArray[i
					/ 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4) + Character.digit(hex.charAt(i + 1), 16));
		}
		return byteArray;
	}

	private void initCipher(boolean encrypt) throws InvalidKeyException, InvalidAlgorithmParameterException {
		String[] cipherConf = configMap.get("CONFIDENTIALITY").split("/");
		if (cipherConf.length < 2) {
			if (encrypt)
				cipher.init(Cipher.ENCRYPT_MODE, encryptionKey);
			else
				cipher.init(Cipher.DECRYPT_MODE, encryptionKey);
			return;
		}
		String paramType = cipherConf[1];

		AlgorithmParameterSpec params = null;

		switch (paramType) {
			case "GCM": // usar o seqNumber to encrypt/disencrypt
				params = getGCMParams();
				if (encrypt)
					cipher.init(Cipher.ENCRYPT_MODE, encryptionKey, params);
				else
					cipher.init(Cipher.DECRYPT_MODE, encryptionKey, params);
				break;

			case "OFB":
				params = getOFBParams();
				if (encrypt)
					cipher.init(Cipher.ENCRYPT_MODE, encryptionKey, params);
				else
					cipher.init(Cipher.DECRYPT_MODE, encryptionKey, params);
				break;

			case "CTR":
				params = getCTRParams();
				if (encrypt)
					cipher.init(Cipher.ENCRYPT_MODE, encryptionKey, params);
				else
					cipher.init(Cipher.DECRYPT_MODE, encryptionKey, params);
				break;

			case "CBC":
				params = getCBCParams();
				if (encrypt)
					cipher.init(Cipher.ENCRYPT_MODE, encryptionKey, params);
				else
					cipher.init(Cipher.DECRYPT_MODE, encryptionKey, params);
				break;

			case "CFB":
				params = getCFBarams();
				if (encrypt)
					cipher.init(Cipher.ENCRYPT_MODE, encryptionKey, params);
				else
					cipher.init(Cipher.DECRYPT_MODE, encryptionKey, params);
				break;

			case "ECB":
				if (encrypt)
					cipher.init(Cipher.ENCRYPT_MODE, encryptionKey);
				else
					cipher.init(Cipher.DECRYPT_MODE, encryptionKey);
				break;

			default:
				System.out.println("Invalid cipher mode");
				break;
		}

		return;
	}

	private AlgorithmParameterSpec getCFBarams() {
		String rawIV = configMap.get("IV");
		IvParameterSpec ivParameterSpec = new IvParameterSpec(hexStringToByteArray(rawIV));
		return ivParameterSpec;
	}

	private AlgorithmParameterSpec getCBCParams() {
		String rawIV = configMap.get("IV");
		IvParameterSpec ivParameterSpec = new IvParameterSpec(hexStringToByteArray(rawIV));
		return ivParameterSpec;
	}

	private AlgorithmParameterSpec getCTRParams() {
		String rawIV = configMap.get("IV");
		IvParameterSpec ivParameterSpec = new IvParameterSpec(hexStringToByteArray(rawIV));
		return ivParameterSpec;
	}

	private AlgorithmParameterSpec getOFBParams() {
		String rawIV = configMap.get("IV");
		IvParameterSpec ivParameterSpec = new IvParameterSpec(hexStringToByteArray(rawIV));
		return ivParameterSpec;
	}

	private GCMParameterSpec getGCMParams() {
		String rawIV = configMap.get("IV");
		byte[] seqNumberByte = ByteBuffer.allocate(4).putInt(sequenceNumber).array();
		byte[] iv = hexStringToByteArray(rawIV);

		byte[] ivToUse = ByteBuffer.allocate(12).array();

		System.arraycopy(seqNumberByte, 0, ivToUse, 0, seqNumberByte.length);
		System.arraycopy(iv, 0, ivToUse, seqNumberByte.length + 1, ivToUse.length - (seqNumberByte.length + 1));

		GCMParameterSpec gcmParameterSpec = new GCMParameterSpec(128, ivToUse);
		return gcmParameterSpec;
	}

	private Map<String, String> getConfig() {
		// neste metodo tenho de gerar a chave, e guarda-la no ficheiro

		Map<String, String> config = new HashMap<>();
		File configFile = new File("SecureTransmission/cryptoConfig.txt");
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
