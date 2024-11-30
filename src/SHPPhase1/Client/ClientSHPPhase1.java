package SHPPhase1.Client;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.FileReader;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.encoders.Hex;

import SHPPhase1.Server.UserDatabase;
import SHPPhase1.Server.UserDatabase.User;

import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.io.BufferedReader;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;

import java.security.MessageDigest;



public class ClientSHPPhase1 {
    private String serverHost = "127.0.0.1";
    private Map<String, String> keyDetails;
    private Map<String, String> serverPublicDetails;
    private int headerSize = 64;
    private int msgType3Size = 0;
    private int nonceSize = 16;

    public ClientSHPPhase1(String userID, String password, int tcpPort, String fileName, String udp_port) throws Exception {
        
        Security.addProvider(new BouncyCastleProvider());
        this.keyDetails = readKeyDetails("SHPPhase1/Client/ClientEECKeyPair.sec");
        this.serverPublicDetails = readKeyDetails("SHPPhase1/Client/ServerEECPubKey.txt");

        // Step 1: Connect to the server
        Socket serverSocket = new Socket(serverHost, tcpPort);
        DataInputStream in = new DataInputStream(serverSocket.getInputStream());
        DataOutputStream out = new DataOutputStream(serverSocket.getOutputStream());

        UserDatabase db = new UserDatabase();

        // Step 2: Send Message 1 (userID)
        out.writeUTF(userID);

        // Step 3: Process Message 2 (Receive Nonces)
        byte[] nonce1 = in.readNBytes(nonceSize);
        byte[] nonce2 = in.readNBytes(nonceSize);
        byte[] nonce3 = in.readNBytes(nonceSize);
        System.out.println("Nonces: " + Hex.toHexString(nonce1) + ", " + Hex.toHexString(nonce2) + ", " + Hex.toHexString(nonce3));

        byte[] nonce4 = createNonce();

        this.msgType3Size = 0;

        // Step 4: Send Message 3 (PBE, Signature, HMAC)
        User u = db.getUser(userID);

        String msg = createMsg(fileName, userID, incrementNonce(nonce3), nonce4, udp_port);
        System.out.println(msg);

        PrivateKey privateKey = getPrivateKey(keyDetails.get("PrivateKey"));

        byte[] PBEHkey = derivePBEHKey(u.getPassword(), u.getSalt().getBytes());

        byte[] encryptedPassword = passwordBasedEncryption(msg, PBEHkey, nonce1);
        byte[] encryptedPasswordHeader = createHeader("encryptedPassword", encryptedPassword.length);
        this.msgType3Size += encryptedPassword.length; 

        byte[] signature = sign(msg, privateKey);
        byte[] signatureHeader = createHeader("signature", signature.length);
        this.msgType3Size += signature.length;

        byte[] hmac = computeHMAC(msg, PBEHkey);
        byte[] hmacHeader = createHeader("hmac", hmac.length);
        this.msgType3Size += hmac.length;

        System.out.println("Encrypted Password Header: " + Hex.toHexString(encryptedPasswordHeader));
        out.write(encryptedPasswordHeader);
        System.out.println("Encrypted Password: " + Hex.toHexString(encryptedPassword));
        out.write(encryptedPassword);
        
        System.out.println("Signature Header: " + Hex.toHexString(signatureHeader));
        out.write(signatureHeader);
        System.out.println("Signature: " + Hex.toHexString(signature));
        out.write(signature);

        System.out.println("HMAC Header: " + Hex.toHexString(hmacHeader));
        out.write(hmacHeader);
        System.out.println("HMAC: " + Hex.toHexString(hmac));
        out.write(hmac);

        // Step 5: Process Message 4
        System.out.println("\n\nMessage 4");
        int msgType4Size = 0;
        byte[] pubKeyClientHeader = in.readNBytes(headerSize);
        byte[] pubKeyClient = in.readNBytes(nbrBytesToRead(pubKeyClientHeader));
        msgType4Size += pubKeyClient.length;
        System.out.println("\nPublic Key Client: " + Hex.toHexString(pubKeyClient));

        byte[] digitalSigServerHeader = in.readNBytes(headerSize);
        byte[] digitalSigServer = in.readNBytes(nbrBytesToRead(digitalSigServerHeader));
        msgType4Size += digitalSigServer.length;
        System.out.println("\nDigital Signature Server: " + Hex.toHexString(digitalSigServer));

        byte[] hmac4Header = in.readNBytes(headerSize);
        byte[] hmac4 = in.readNBytes(nbrBytesToRead(hmac4Header));
        msgType4Size += hmac4.length;
        System.out.println("\nHMAC4: " + Hex.toHexString(hmac4));

        byte[] pubKeyDecrypted = decryptWithPrivateKey(pubKeyClient, privateKey);
        System.out.println("\nDecrypted Public Key: " + Hex.toHexString(pubKeyDecrypted));
        PublicKey publicKey = getPublicKey(serverPublicDetails.get("PublicKey"));
        String msgInPubKeyDecrypted = new String(pubKeyDecrypted, StandardCharsets.UTF_8);
        System.out.println("\nMessage in Public Key Decrypted: " + msgInPubKeyDecrypted);

        String[] msgSplit = msgInPubKeyDecrypted.split("\\|\\|");
        String confirmation = msgSplit[0];
        String nonce4plus1 = msgSplit[1];
        String nonce5 = msgSplit[2];
        String cryptoConfig = msgSplit[3];
        String newMsgInPubKeyDecrypted = confirmation + "||" + userID + "||" + nonce4plus1 + "||" + nonce5 + "||" + cryptoConfig;
        System.out.println("\nNew Message in Public Key Decrypted: " + newMsgInPubKeyDecrypted);

        //Map<String, byte[]> payloadType4 = getMsgType4Payload(msgType4Size, pubKeyDecrypted);

        if (!verify(newMsgInPubKeyDecrypted.getBytes("UTF-8"), digitalSigServer, publicKey)) {
            throw new SecurityException("Server signature verification failed.");
        }

        String msgInHmac = getMsgInHmac4(confirmation, nonce4plus1, cryptoConfig);
        System.out.println("\nMessage in HMAC4: " + msgInHmac);

        if (!validateHMAC(PBEHkey, msgInHmac.getBytes(), hmac4)) {
            throw new SecurityException("Hmac verification failed.");
        }

    }

    private String getMsgInHmac4(String filename, String nonce4plus1, String config){
        return filename + "||" + nonce4plus1 + "||" + config;
    }

    public static byte[] encryptWithClientPublicKey(byte[] data, PublicKey clientPublicKey) throws Exception {
        Cipher cipher = Cipher.getInstance("ECIES");
        cipher.init(Cipher.ENCRYPT_MODE, clientPublicKey);
        return cipher.doFinal(data);
    }

    private byte[] decryptWithPrivateKey(byte[] encryptedMessage, PrivateKey privateKey) throws Exception {
        Cipher cipher = Cipher.getInstance("ECIES");
        cipher.init(Cipher.DECRYPT_MODE, privateKey);
        return cipher.doFinal(encryptedMessage);
    }

    private static byte[] sign(String data, PrivateKey privateKey) throws Exception {
        Signature signature = Signature.getInstance("SHA256withECDSA", "BC");
        signature.initSign(privateKey);
        signature.update(data.getBytes());
        return Hex.encode(signature.sign());
    }

    private static boolean verify(byte[] decryptedMsg, byte[] signature, PublicKey publicKey) throws Exception {
        Signature sig = Signature.getInstance("SHA256withECDSA", "BC");
        sig.initVerify(publicKey);
        sig.update(decryptedMsg);
        return sig.verify(Hex.decode(signature));
    }
	
    private byte[] passwordBasedEncryption(String msg, byte[] key, byte[] iv) throws Exception {        
        return encryptPBEH(msg, key, iv);
    }

    public static byte[] derivePBEHKey(String password, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, 65356, 256);
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        return factory.generateSecret(spec).getEncoded();
    }

    public static byte[] encryptPBEH(String plaintext, byte[] key, byte[] iv) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        SecretKeySpec secretKeySpec = new SecretKeySpec(key, "AES");
        IvParameterSpec ivSpec = new IvParameterSpec(iv);
        cipher.init(Cipher.ENCRYPT_MODE, secretKeySpec, ivSpec);
        byte[] ciphertext = cipher.doFinal(plaintext.getBytes());
        System.out.println("Encrypting: " + plaintext);
        System.out.println("Ciphertext: " + ciphertext);
        return ciphertext;
    }
    
    public static String decryptPBEH(String ciphertext, byte[] key, byte[] iv) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        SecretKeySpec secretKeySpec = new SecretKeySpec(key, "AES");
        IvParameterSpec ivSpec = new IvParameterSpec(iv);
        System.out.println("Decrypting: " + ciphertext);
        System.out.println("CipherText: " + Hex.decode(ciphertext));
        cipher.init(Cipher.DECRYPT_MODE, secretKeySpec, ivSpec);
        byte[] plaintext = cipher.doFinal(Hex.decode(ciphertext));
        return new String(plaintext);
    }

    private byte[] computeHMAC(String msg, byte[] key) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        SecretKeySpec secretKeySpec = new SecretKeySpec(key, "HmacSHA256");
        mac.init(secretKeySpec);
        byte[] hmac = mac.doFinal(msg.getBytes());
        return Hex.encode(hmac);
    }

    public static boolean validateHMAC(byte[] key, byte[] message, byte[] receivedHMAC) throws Exception {
        SecretKeySpec keySpec = new SecretKeySpec(key, "HmacSHA256");
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(keySpec);
        byte[] computedHMAC = mac.doFinal(message);
        computedHMAC = Hex.encode(computedHMAC);

        System.out.println("computedHmac = " + Hex.toHexString(computedHMAC));
        System.out.println("receivedHmac = " + Hex.toHexString(receivedHMAC));

        return Hex.toHexString(computedHMAC).equals(Hex.toHexString(receivedHMAC));
    }

    private Map<String, byte[]> getMsgType4Payload(int msgType3Size, byte[] decryptedMsg){
        Map<String, byte[]> map = new HashMap<>();
        int srcPos = 0;

        byte[] msgType3 = new byte[msgType3Size];
        System.arraycopy(decryptedMsg, srcPos, msgType3, 0, msgType3Size);
        map.put("msgType3", msgType3);
        srcPos += msgType3Size;        

        byte[] nonce4 = new byte[nonceSize];
        System.arraycopy(decryptedMsg, srcPos, nonce4, 0, nonceSize);
        map.put("nonce4", nonce4);
        srcPos+= nonceSize;

        byte[] nonce5 = new byte[nonceSize];
        System.arraycopy(decryptedMsg, srcPos, nonce5, 0, nonceSize);
        map.put("nonce5", nonce5);
        srcPos += nonceSize;

        int configLen = decryptedMsg.length - srcPos;
        byte[] config = new byte[configLen];
        System.arraycopy(decryptedMsg, srcPos, config, 0, configLen);
        map.put("config", config);

        return map;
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

    private byte[] createNonce(){
        return SecureRandom.getSeed(nonceSize);
    }

    private String createMsg(String fileName, String userID, byte[] nonce1, byte[] nonce2, String udp_port) {
        return fileName + "||" + userID + "||" + Hex.toHexString(nonce1) + "||" + Hex.toHexString(nonce2) + "||" + udp_port;
    }

    private int generateCounter() {
        return new SecureRandom().nextInt(Integer.MAX_VALUE);
    }

    private byte[] generateNonce() {
        byte[] nonce = new byte[16];
        new SecureRandom().nextBytes(nonce);
        return nonce;
    }

    private byte[] incrementNonce(byte[] nonce){
        int n = byteArrayToInt(nonce) + 1;

        return intToByteArray(n);
    }

    private PublicKey getPublicKey(String publicKeyString) throws Exception {
        byte[] publicKeyBytes = Hex.decode(publicKeyString);
        X509EncodedKeySpec keySpec = new X509EncodedKeySpec(publicKeyBytes);
        KeyFactory keyFactory = KeyFactory.getInstance("EC");
        return keyFactory.generatePublic(keySpec);
    }

    private PrivateKey getPrivateKey(String privateKeyString) throws Exception {
        byte[] privateKeyBytes = Hex.decode(privateKeyString);
        PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(privateKeyBytes);
        KeyFactory keyFactory = KeyFactory.getInstance("EC");
        return keyFactory.generatePrivate(keySpec);
    }

    private Map<String, String> readKeyDetails(String filePath) {
        Map<String, String> keyDetails = new HashMap<>();
        try (BufferedReader reader = new BufferedReader(new FileReader(filePath))) {
            String line;
            while ((line = reader.readLine()) != null) {
                // Split the line into key and value based on ": "
                String[] parts = line.split(": ", 2);
                if (parts.length == 2) {
                    keyDetails.put(parts[0].trim(), parts[1].trim());
                }
            }
        } catch (IOException e) {
            e.printStackTrace();
        }
        return keyDetails;
    }

    private byte[] createHeader(String str, int len) {
        // Ensure the string fits in 32 bytes
        byte[] stringBytes = str.getBytes(StandardCharsets.UTF_8);
        if (stringBytes.length > headerSize/2) {
            throw new IllegalArgumentException("String is too long to fit in 32 bytes");
        }

        // Create a byte array of length 64
        byte[] result = new byte[headerSize];

        // Copy the string bytes into the first 32 bytes
        System.arraycopy(stringBytes, 0, result, 0, stringBytes.length);

        // Convert the integer to 4 bytes and put it in the second half
        byte[] intBytes = intToByteArray(len);
        System.arraycopy(intBytes, 0, result, headerSize/2, intBytes.length);

        // The remaining bytes in both sections will be 0-filled by default
        return result;
    }

    private int nbrBytesToRead(byte[] header){
        byte[] intBytes = new byte[headerSize/2];
        System.arraycopy(header, headerSize/2, intBytes, 0, intBytes.length);

        return byteArrayToInt(intBytes);
    }

}

/*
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
		byte[] signedData = /* Combine request-confirmation, userID, Nonce3+1, Nonce4, cryptoConfig ;
		signature.update(signedData);
		if (!signature.verify(digitalSignature)) {
			throw new SecurityException("Digital signature verification failed");
		}

		System.out.println("Message Type 4 processed successfully.");
	}

 */




/* 
    private static String hashPassword(String password, String salt) throws NoSuchAlgorithmException, InvalidKeySpecException {
        KeySpec spec = new PBEKeySpec(password.toCharArray(), salt.getBytes(), 65536, 128);
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        byte[] hash = factory.generateSecret(spec).getEncoded();
        return Base64.getEncoder().encodeToString(hash);
    }

    private static boolean verifyPassword(String password, String salt, String storedHash) throws NoSuchAlgorithmException, InvalidKeySpecException {
        String newHash = hashPassword(password, salt);
        return newHash.equals(storedHash);
    }

*/