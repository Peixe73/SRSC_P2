package SHPPhase2.Server;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.FileReader;
import java.io.IOException;
import java.math.BigInteger;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Scanner;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.DHParameterSpec;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.PBEParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.encoders.Hex;

import SHPPhase2.Generator.Utils2;
import SHPPhase2.Server.UserDatabase.User;

public class ServerSHPPhase2 {

    private int headerSize = 32;
    private int nonceSize = 16;
    private Map<String, String> keyDetails;
    private Map<String, String> mapCryptoConfig;
    private String filename = "";
    private int tcpPort;
    private String udpPort;
    private static BigInteger g512 = new BigInteger(
            "153d5d6172adb43045b68ae8e1de1070b6137005686d29d3d73a7"
                    + "749199681ee5b212c9b96bfdcfa5b20cd5e3fd2044895d609cf9b"
                    + "410b7a0f12ca1cb9a428cc",
            16);
    private static BigInteger p512 = new BigInteger(
            "9494fec095f3b85ee286542b3836fc81a5dd0a0349b4c239dd387"
                    + "44d488cf8e31db8bcb7d33b41abb9e5a33cca9144b1cef332c94b"
                    + "f0573bf047a3aca98cdf3b",
            16);

    public ServerSHPPhase2(int tcpPort) {
        try {
            this.tcpPort = tcpPort;
            Security.addProvider(new BouncyCastleProvider());
            this.keyDetails = readKeyDetails("SHPPhase2/Server/ServerEECKeyPair.sec");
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
                // out.writeUTF("Invalid userID");
                System.out.println("Invalid userID: " + userID);
            } else {
                // out.writeUTF("Valid userID: " + userID);
                System.out.println("Valid userID: " + userID);
            }

            String clientPublicKeyString = user.getPublicKey();

            // Step 3: Send Message 2 (Server Nonces)
            byte[] nonce1 = SecureRandom.getSeed(nonceSize);
            byte[] nonce2 = SecureRandom.getSeed(nonceSize);
            byte[] nonce3 = SecureRandom.getSeed(nonceSize);
            System.out.println("\nNonces: " + Hex.toHexString(nonce1) + ", " + Hex.toHexString(nonce2) + ", "
                    + Hex.toHexString(nonce3));
            out.write(nonce1);
            out.write(nonce2);
            out.write(nonce3);

            // Step 4: Process Message 3
            byte[] encryptedPasswordHeader = in.readNBytes(headerSize);
            System.out.println("\nEncrypted Password Header: " + Hex.toHexString(encryptedPasswordHeader));
            byte[] encryptedPassword = in.readNBytes(nbrBytesToRead(encryptedPasswordHeader));
            System.out.println("\nEncrypted Password: " + Hex.toHexString(encryptedPassword));

            byte[] ydhClientHeader = in.readNBytes(headerSize);
            System.out.println("\nYDH Client Header: " + Hex.toHexString(ydhClientHeader));
            byte[] ydhClient = in.readNBytes(nbrBytesToRead(ydhClientHeader));
            System.out.println("\nYDH Client: " + Hex.toHexString(ydhClient));

            byte[] signatureHeader = in.readNBytes(headerSize);
            System.out.println("\nSignature Header: " + Hex.toHexString(signatureHeader));
            byte[] signature = in.readNBytes(nbrBytesToRead(signatureHeader));
            System.out.println("\nSignature: " + Hex.toHexString(signature));

            byte[] hmacHeader = in.readNBytes(headerSize);
            System.out.println("\nHMAC Header: " + Hex.toHexString(hmacHeader));
            byte[] hmac = in.readNBytes(nbrBytesToRead(hmacHeader));
            System.out.println("\nHMAC: " + Hex.toHexString(hmac));
            // Decrypt and verify data using server cryptographic parameters

            int nonce2AsInt = ByteBuffer.wrap(nonce2).getInt();
            nonce2AsInt = Math.abs(nonce2AsInt);
            nonce2AsInt = nonce2AsInt / 65536;
            System.out.println("\nNonce2Int: " + nonce2AsInt);

            Key PBEHkey = derivePBEHKey(user.getPassword(), user.getSalt().getBytes(), nonce2AsInt);

            String ciphertext = Hex.toHexString(encryptedPassword);

            String decryptedMsg = decryptPBEH(ciphertext, PBEHkey, user.getSalt().getBytes(), nonce2AsInt);

            System.out.println("Decrypted Message: " + decryptedMsg);

            String[] msgSplit = decryptedMsg.split("\\|\\|");
            this.filename = msgSplit[0];
            String receivedUserID = msgSplit[1];
            String nonce3Plus1 = msgSplit[2];
            String receivedNonce4 = msgSplit[3];
            this.udpPort = msgSplit[4];

            // Validate userID
            if (!receivedUserID.equals(user.getUserId())) {
                throw new SecurityException("UserID mismatch");
            }

            // Validate Nonce3+1
            byte[] expectedNonce3Plus1 = incrementNonce(nonce3);
            System.out.println("Expected Nonce3+1: " + Hex.toHexString(expectedNonce3Plus1));
            System.out.println("Received Nonce3+1: " + nonce3Plus1);
            if (!nonce3Plus1.equals(Hex.toHexString(expectedNonce3Plus1))) {
                throw new SecurityException("Nonce3+1 mismatch");
            }

            decryptedMsg = decryptedMsg + "||" + Hex.toHexString(ydhClient);
            System.out.println("\nMsgWithDH: " + decryptedMsg);

            // Verify the digital signature
            PublicKey clientPublicKey = getPublicKey(clientPublicKeyString);
            if (!verify(decryptedMsg.getBytes("UTF-8"), signature, clientPublicKey)) {
                throw new SecurityException("Invalid Digital Signature");
            }
            System.out.println("Digital Signature verified successfully.");

            String msgInHmac = getMsgInHmac3(filename, receivedUserID, nonce3Plus1, receivedNonce4, udpPort,
                    Hex.toHexString(ydhClient));
            System.out.println("Message in HMAC: " + msgInHmac);

            // Validate HMAC
            if (!validateHMAC(PBEHkey, msgInHmac.getBytes(), hmac)) {
                throw new SecurityException("Hmac verification failed.");
            }

            // Step 5: Send Message 4
            // Prepare data for encryption with the client's public key

            System.out.println("\n\nSending Message 4...");

            String requestConfirmation = "Request Confirmed";
            byte[] nonce4Plus1 = incrementNonce(receivedNonce4.getBytes());
            byte[] nonce5 = SecureRandom.getSeed(nonceSize);
            System.out.println("\nNonce5: " + Hex.toHexString(nonce5));
            byte[] cryptoConfig = getConfigBytes();
            byte[] requestConfirmationData = createRequestConfirmationData(requestConfirmation, nonce4Plus1, nonce5,
                    cryptoConfig);
            System.out.println("\nRequest Confirmation Data: " + Hex.toHexString(requestConfirmationData));

            DHParameterSpec dhParams = new DHParameterSpec(p512, g512);
            KeyPairGenerator keyGen = KeyPairGenerator.getInstance("DH", "BC");
            keyGen.initialize(dhParams);
            KeyPair serverPair = keyGen.generateKeyPair();
            PrivateKey serverPrivKey = serverPair.getPrivate();
            PublicKey serverPubKey = serverPair.getPublic();
            byte[] ydhServer = serverPubKey.getEncoded();
            byte[] ydhServerHeader = createHeader(ydhServer.length);

            // Encrypt the data using the client's public key
            byte[] encryptedData = encryptWithClientPublicKey(requestConfirmationData, clientPublicKey);

            // Prepare data for signing
            byte[] requestConfirmationDataSigning = createRequestConfirmationDataForSigning(requestConfirmation,
                    receivedUserID, nonce4Plus1, nonce5, cryptoConfig, ydhServer);
            // Sign the data
            PrivateKey privateKey = getPrivateKey(keyDetails.get("PrivateKey"));
            byte[] signatureData = sign(requestConfirmationDataSigning, privateKey);

            // Generate the HMAC for integrity
            byte[] hmac4Value = computeHMAC(requestConfirmationDataSigning, PBEHkey);

            // Construct the final message
            out.write(createHeader(encryptedData.length));
            out.write(encryptedData); // Ekpubclient
            System.out.println("\nEncrypted Data: " + Hex.toHexString(encryptedData));
            out.write(ydhServerHeader);
            out.write(ydhServer);
            System.out.println("\nYdhServer: " + Hex.toHexString(ydhServer));
            out.write(createHeader(signatureData.length));
            out.write(signatureData); // DigitalSig
            System.out.println("\nSignature Data: " + Hex.toHexString(signatureData));
            out.write(createHeader(hmac4Value.length));
            out.write(hmac4Value); // HMACkmac
            System.out.println("\nHMAC Data: " + Hex.toHexString(hmac4Value));

            // Send the message to the client
            // System.out.println(Hex.toHexString(messageStream.toByteArray()));
            System.out.println("\nMessage Type 4 sent successfully.");

            System.out.println("\n\nProcessing Message 5...");

            this.mapCryptoConfig = parseConfigBytes(cryptoConfig);
            System.out.println("\nCrypto Config: " + this.mapCryptoConfig);

            String encryptionAlgorithm = mapCryptoConfig.get("CONFIDENTIALITY");
            String integrity = mapCryptoConfig.get("INTEGRITY");
            //Cipher cipher = Cipher.getInstance(encryptionAlgorithm, "BC");
            SecretKeySpec hmacKey = null;
            Mac mac = null;
            MessageDigest digest = null;
            if (integrity.equals("HMAC")) {
                String macAlgorithm = mapCryptoConfig.get("MAC");
                String macKey = mapCryptoConfig.get("MACKEY");
                hmacKey = new SecretKeySpec(hexStringToByteArray(macKey), macAlgorithm);
                mac = Mac.getInstance(macAlgorithm);
                mac.init(hmacKey);
            } else if (integrity.equals("H")) {
                try {
                    String HAlgorithm = mapCryptoConfig.get("H");
                    digest = MessageDigest.getInstance(HAlgorithm);
                } catch (NoSuchAlgorithmException e) {
                    throw new RuntimeException(e);
                }
            }

            byte[] encryptedAckHeader = in.readNBytes(headerSize);
            int encryptedAckLength = nbrBytesToRead(encryptedAckHeader);
            byte[] encryptedAckPayload = in.readNBytes(encryptedAckLength);
            System.out.println("\nEncrypted Acknowledgment Payload: " + Hex.toHexString(encryptedAckPayload));

            byte[] hmacHeaderSyncronization = in.readNBytes(headerSize);
            int hmacLength = nbrBytesToRead(hmacHeaderSyncronization);
            byte[] ackHMAC = in.readNBytes(hmacLength);
            System.out.println("\nAcknowledgment HMAC: " + Hex.toHexString(ackHMAC));

            KeyAgreement serverKeyAgree = KeyAgreement.getInstance("DH", "BC");
            KeyFactory keyFactory = KeyFactory.getInstance("DH", "BC");
            X509EncodedKeySpec keySpec = new X509EncodedKeySpec(ydhClient);
            PublicKey clientPubKeyRestored = keyFactory.generatePublic(keySpec);
            serverKeyAgree.init(serverPrivKey);
            serverKeyAgree.doPhase(clientPubKeyRestored, true);
            byte[] serverShared = null;
            if (mac != null) {
                serverShared = mac.doFinal(serverKeyAgree.generateSecret());
            } else {
                serverShared = digest.digest(serverKeyAgree.generateSecret());
            }

            int keyLength = 32;
            int ivLength = 16;
            byte[] encryptionKeyBytes = Arrays.copyOfRange(serverShared, 0, keyLength);
            byte[] ivBytes = Arrays.copyOfRange(serverShared, keyLength, keyLength + ivLength);
            //SecretKeySpec encryptionKey = new SecretKeySpec((serverShared),
            //        encryptionAlgorithm.split("/")[0]);

            SecretKeySpec encryptionKey = new SecretKeySpec(encryptionKeyBytes, "AES");
            IvParameterSpec ivSpec = new IvParameterSpec(ivBytes);

            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding", "BC");
            cipher.init(Cipher.DECRYPT_MODE, encryptionKey, ivSpec);
            String ackPayload = new String(cipher.doFinal(encryptedAckPayload));

            /*
            byte[] decryptedAckPayload = decryptWithSharedKey(cipher, encryptedAckPayload, encryptionAlgorithm,
                    encryptionKey, rawIVS);
            String ackPayload = new String(decryptedAckPayload, StandardCharsets.UTF_8);
            ackPayload = Hex.toHexString(decryptedAckPayload);
            */
            System.out.println("\nDecrypted Acknowledgment Payload: " + ackPayload);

            System.out.println("\nAcknowledgment Signature Verified Successfully.");

            byte[] message5HMAC = null;
            if (mac != null) {
                message5HMAC = mac.doFinal(encryptedAckPayload);
            } else {
                message5HMAC = digest.digest(encryptedAckPayload);
            }
            message5HMAC = Hex.encode(message5HMAC);
            System.out.println("computedHmac = " + Hex.toHexString(message5HMAC));
            System.out.println("receivedHmac = " + Hex.toHexString(ackHMAC));

            if (Hex.toHexString(message5HMAC).equals(Hex.toHexString(ackHMAC))) {
                System.out.println("\nAcknowledgment HMAC Verified Successfully.");
            } else {
                throw new SecurityException("Acknowledgment HMAC Verification Failed.");
            }

            /*
             * if (!validateHMAC(PBEHkey, encryptedAckPayload, ackHMAC)) {
             * throw new SecurityException("Acknowledgment HMAC Verification Failed.");
             * }
             */
            System.out.println("\nAcknowledgment HMAC Verified Successfully.");

            String[] ackData = ackPayload.split("\\|\\|");
            String confirmationAck = ackData[0];
            String receivedNonce5Plus1 = ackData[1];
            System.out.println("\nConfirmation Ack: " + confirmationAck);
            System.out.println("\nReceived Nonce5+1: " + receivedNonce5Plus1);

            byte[] expectedNonce5Plus1 = incrementNonce(nonce5);
            System.out.println("\nExpected Nonce5+1: " + Hex.toHexString(expectedNonce5Plus1));
            System.out.println("\nReceived Nonce5+1: " + receivedNonce5Plus1);
            String expectedNonce5Plus1Hex = Hex.toHexString(expectedNonce5Plus1);
            if (!receivedNonce5Plus1.equals(expectedNonce5Plus1Hex)) {
                throw new SecurityException("Nonce5+1 mismatch in Acknowledgment.");
            }

            System.out.println("\nAcknowledgment Nonce Verified Successfully.");

            System.out.println("\nMessage 5 Processed Successfully.");

        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    public Map<String, String> getCryptoConfig() {
        return mapCryptoConfig;
    }

    public String getFilename() {
        return filename;
    }

    public int getPort() {
        return tcpPort;
    }

    public String getHostName() {
        String[] tmp = udpPort.split(":");
        return tmp[0];
    }

    public int getIpAddress() {
        String[] tmp = udpPort.split(":");
        return Integer.parseInt(tmp[1]);
    }

    public String getUdpPort() {
        return udpPort;
    }

    private Map<String, String> parseConfigBytes(byte[] configBytes) {
        Map<String, String> config = new HashMap<>();
        String content = new String(configBytes, StandardCharsets.UTF_8);

        // Split the content into lines
        String[] lines = content.split("\\r?\\n");
        for (String line : lines) {
            if (line.trim().isEmpty())
                continue; // Skip empty lines
            String[] parts = line.split(":", 2); // Split only at the first colon
            if (parts.length == 2) {
                config.put(parts[0].trim(), parts[1].trim());
            } else {
                System.err.println("Skipping invalid line: " + line);
            }
        }
        return config;
    }

    private String getMsgInHmac3(String filename, String userId, String nonce3, String nonce4, String udp_port,
            String ydhClient) {
        return filename + "||" + userId + "||" + nonce3 + "||" + nonce4 + "||" + udp_port + "||" + ydhClient;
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

    private byte[] getConfigBytes() {
        Map<String, String> map = getConfig();
        ByteArrayOutputStream byteArrayOutputStream = new ByteArrayOutputStream();
        try {
            for (Map.Entry<String, String> entry : map.entrySet()) {
                // Convert each key and value to bytes and append to the output stream
                byteArrayOutputStream.write(entry.getKey().getBytes());
                byteArrayOutputStream.write(":".getBytes()); // Adding a separator (colon)
                byteArrayOutputStream.write(entry.getValue().getBytes());
                byteArrayOutputStream.write("\n".getBytes()); // New line after each entry (optional)
            }
        } catch (Exception e) {
            e.printStackTrace();
        }

        // Return the byte array
        return byteArrayOutputStream.toByteArray();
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

    public static PublicKey getPublicKey(String publicKeyString) throws Exception {
        byte[] publicKeyBytes = Hex.decode(publicKeyString);
        X509EncodedKeySpec keySpec = new X509EncodedKeySpec(publicKeyBytes);
        KeyFactory keyFactory = KeyFactory.getInstance("EC");
        return keyFactory.generatePublic(keySpec);
    }

    public static PrivateKey getPrivateKey(String privateKeyString) throws Exception {
        byte[] privateKeyBytes = Hex.decode(privateKeyString);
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

    public static Key derivePBEHKey(String password, byte[] salt, int iterationCount) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, iterationCount, 256);
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBEWITHSHA256AND192BITAES-CBC-BC", "BC");
        return factory.generateSecret(spec);
    }

    public static byte[] encryptPBEH(String plaintext, Key key, byte[] salt, int iterationCount) throws Exception {
        Cipher cipher = Cipher.getInstance("PBEWITHSHA256AND192BITAES-CBC-BC", "BC");
        PBEParameterSpec pbeSpec = new PBEParameterSpec(salt, iterationCount);
        cipher.init(Cipher.ENCRYPT_MODE, key, pbeSpec);
        byte[] ciphertext = cipher.doFinal(plaintext.getBytes());
        System.out.println("Encrypting: " + plaintext);
        System.out.println("Ciphertext: " + ciphertext);
        return ciphertext;
    }

    public static String decryptPBEH(String ciphertext, Key key, byte[] salt, int iterationCount) throws Exception {
        Cipher cipher = Cipher.getInstance("PBEWITHSHA256AND192BITAES-CBC-BC", "BC");
        PBEParameterSpec pbeSpec = new PBEParameterSpec(salt, iterationCount);
        System.out.println("Decrypting: " + ciphertext);
        System.out.println("CipherText: " + Hex.decode(ciphertext));
        cipher.init(Cipher.DECRYPT_MODE, key, pbeSpec);
        byte[] plaintext = cipher.doFinal(Hex.decode(ciphertext));
        return new String(plaintext);
    }

    private int nbrBytesToRead(byte[] header) {
        byte[] intBytes = new byte[headerSize / 2];
        System.arraycopy(header, headerSize / 2, intBytes, 0, intBytes.length);

        return byteArrayToInt(intBytes);
    }

    // Helper method to convert byte array to int
    private int byteArrayToInt(byte[] b) {
        return (b[0] << 24) + ((b[1] & 0xFF) << 16) + ((b[2] & 0xFF) << 8) + (b[3] & 0xFF);
    }

    private byte[] incrementNonce(byte[] nonce) {
        int n = byteArrayToInt(nonce) + 1;

        return intToByteArray(n);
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

    private static boolean verify(byte[] decryptedMsg, byte[] signature, PublicKey publicKey) throws Exception {
        Signature sig = Signature.getInstance("SHA256withECDSA");
        sig.initVerify(publicKey);
        sig.update(decryptedMsg);
        return sig.verify(Hex.decode(signature));
    }

    private byte[] computeHMAC(byte[] msg, Key key) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        byte[] keyEncoded = key.getEncoded();
        SecretKeySpec secretKeySpec = new SecretKeySpec(keyEncoded, "HmacSHA256");
        mac.init(secretKeySpec);
        byte[] hmac = mac.doFinal(msg);
        return Hex.encode(hmac);
    }

    public static boolean validateHMAC(Key key, byte[] message, byte[] receivedHMAC) throws Exception {
        byte[] keyEncoded = key.getEncoded();
        SecretKeySpec keySpec = new SecretKeySpec(keyEncoded, "HmacSHA256");
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(keySpec);
        byte[] computedHMAC = mac.doFinal(message);
        computedHMAC = Hex.encode(computedHMAC);

        System.out.println("computedHmac = " + Hex.toHexString(computedHMAC));
        System.out.println("receivedHmac = " + Hex.toHexString(receivedHMAC));

        return Hex.toHexString(computedHMAC).equals(Hex.toHexString(receivedHMAC));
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

    private byte[] createRequestConfirmationData(String requestConfirmation, byte[] nonce4Plus1, byte[] nonce5,
            byte[] cryptoConfig) throws IOException {
        String msg = requestConfirmation + "||" + Hex.toHexString(nonce4Plus1) + "||" + Hex.toHexString(nonce5) + "||"
                + Hex.toHexString(cryptoConfig);
        System.out.println("\nRequestConfirmationData = " + msg);
        return msg.getBytes();
    }

    private byte[] createRequestConfirmationDataForSigning(String requestConfirmation, String userId,
            byte[] nonce4Plus1, byte[] nonce5, byte[] cryptoConfig, byte[] ydhServer) throws IOException {
        String msg = requestConfirmation + "||" + userId + "||" + Hex.toHexString(nonce4Plus1) + "||"
                + Hex.toHexString(nonce5) + "||" + Hex.toHexString(cryptoConfig) + "||" + Hex.toHexString(ydhServer);
        System.out.println("\nRequestConfirmationDataForSigning = " + msg);
        return msg.getBytes();
    }

    private static byte[] sign(byte[] data, PrivateKey privateKey) throws Exception {
        Signature signature = Signature.getInstance("SHA256withECDSA", "BC");
        signature.initSign(privateKey);
        signature.update(data);
        return Hex.encode(signature.sign());
    }

    private byte[] createHeader(int len) {
        // Ensure the string fits in 32 bytes
        /*
        byte[] stringBytes = str.getBytes(StandardCharsets.UTF_8);
        if (stringBytes.length > headerSize / 2) {
            throw new IllegalArgumentException("String is too long to fit in 16 bytes");
        }
        */

        String version = "0001";
        String protocolRelease = "0002";
        String msgType = "type0001";

        // Create a byte array of length 32
        byte[] result = new byte[headerSize];

        // Copy the string bytes into the first 16 bytes
        System.arraycopy(version.getBytes(), 0, result, 0, 4);
        System.arraycopy(protocolRelease.getBytes(), 0, result, 4, 4);
        System.arraycopy(msgType.getBytes(), 0, result, 8, 8);

        // Convert the integer to 4 bytes and put it in the second half
        byte[] intBytes = intToByteArray(len);
        System.arraycopy(intBytes, 0, result, headerSize / 2, intBytes.length);

        // The remaining bytes in both sections will be 0-filled by default
        return result;
    }

    public byte[] decryptWithSharedKey(Cipher cipher, byte[] data, String encryptionAlgorithm,
            SecretKeySpec encryptionKey, String rawIV) throws Exception {
        String[] cipherConf = encryptionAlgorithm.split("/");
        AlgorithmParameterSpec params = null;
        String paramType = cipherConf[1];
        if (paramType.equals("GCM")) {
            params = getGCMParams(rawIV);
        } else {
            params = getStandardParams(rawIV);
        }
        if (paramType.equals("ECB"))
            cipher.init(Cipher.DECRYPT_MODE, encryptionKey);
        else
            cipher.init(Cipher.DECRYPT_MODE, encryptionKey, params);
        return cipher.doFinal(data);
    }

    private AlgorithmParameterSpec getStandardParams(String rawIV) {
        IvParameterSpec ivParameterSpec = new IvParameterSpec(hexStringToByteArray(rawIV));
        return ivParameterSpec;
    }

    private GCMParameterSpec getGCMParams(String rawIV) {
        byte[] iv = hexStringToByteArray(rawIV);
        GCMParameterSpec gcmParameterSpec = new GCMParameterSpec(128, iv);
        return gcmParameterSpec;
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
}
