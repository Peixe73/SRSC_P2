package SHPPhase1.Server;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.FileReader;
import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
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
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.encoders.Hex;

import SHPPhase1.Generator.Utils2;
import SHPPhase1.Server.UserDatabase.User;

public class ServerSHPPhase1 {

    private int headerSize = 64;
    private int nonceSize = 16;
    private Map<String, String> keyDetails;

    public ServerSHPPhase1(int tcpPort) {
        try {
            Security.addProvider(new BouncyCastleProvider());
            this.keyDetails = readKeyDetails("SHPPhase1/Server/ServerEECKeyPair.sec");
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
            out.write(nonce1);
            out.write(nonce2);
            out.write(nonce3);
            out.flush();

            // Step 4: Process Message 3
            byte[] encryptedPasswordHeader = in.readNBytes(headerSize);
            byte[] encryptedPassword = in.readNBytes(nbrBytesToRead(encryptedPasswordHeader));

            byte[] signatureHeader = in.readNBytes(headerSize);
            byte[] signature = in.readNBytes(nbrBytesToRead(signatureHeader));

            byte[] hmacHeader = in.readNBytes(headerSize);
            byte[] hmac = in.readNBytes(nbrBytesToRead(hmacHeader));
            // Decrypt and verify data using server cryptographic parameters

            byte[] PBEHkey = derivePBEHKey(user.getPassword(), user.getSalt().getBytes());

            String ciphertext = Hex.toHexString(encryptedPassword);
            String decryptedMsg = decryptPBEH(ciphertext, PBEHkey, nonce1);

            System.out.println("Decrypted Message: " + decryptedMsg);

            String[] msgSplit = decryptedMsg.split(":");
            String filename = msgSplit[0];
            String receivedUserID = msgSplit[1];
            String nonce3Plus1 = msgSplit[2];
            String receivedNonce4 = msgSplit[3];
            String udpPort = msgSplit[4];

            // Validate userID
            if (!receivedUserID.equals(user.getUserId())) {
                throw new SecurityException("UserID mismatch");
            }

            // Validate Nonce3+1
            byte[] expectedNonce3Plus1 = incrementNonce(nonce3);
            if (!nonce3Plus1.equals(new String(expectedNonce3Plus1, "UTF-8"))) {
                throw new SecurityException("Nonce3+1 mismatch");
            }

            // Verify the digital signature
            PublicKey clientPublicKey = getPublicKey(clientPublicKeyString);
            if (!verify(decryptedMsg.getBytes("UTF-8"), signature, clientPublicKey)) {
                throw new SecurityException("Invalid Digital Signature");
            }
            System.out.println("Digital Signature verified successfully.");

            String msgInHmac = getMsgInHmac3(filename, receivedUserID, nonce3Plus1, receivedNonce4, udpPort);

            // Validate HMAC
            if (!validateHMAC(PBEHkey, msgInHmac.getBytes(), hmac)) {
                throw new SecurityException("Hmac verification failed.");
            }

            // Step 5: Send Message 4
            /*
             * byte[] cryptoConfig = getConfig();
             * byte[] encryptedConfig = encryptWithClientPublicKey(cryptoConfig,
             * user.getPublicKey());
             * out.write(encryptedConfig);
             * out.write(signData(encryptedConfig));
             * 
             * // Step 6: Process Message 5
             * byte[] acknowledgment = in.readNBytes(128); // Adjust size as needed
             * // TODO: Validate acknowledgment
             * 
             * System.out.println("Handshake completed successfully.");
             */

        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    private String getMsgInHmac3(String filename, String userId, String nonce3, String nonce4, String udp_port) {
        return filename + ":" + userId + ":" + nonce3 + ":" + nonce4 + ":" + Integer.parseInt(udp_port);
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

    /*
     * public static void processMessageType3(
     * byte[] receivedMessage, String password, PublicKey clientPublicKey, SecretKey
     * hmacKey)
     * throws Exception {
     * 
     * ByteBuffer buffer = ByteBuffer.wrap(receivedMessage);
     * 
     * // Step 1: Extract components
     * byte[] encryptedData = new byte[encrypted data size];
     * buffer.get(encryptedData);
     * 
     * byte[] salt = new byte[16]; // Salt is 16 bytes
     * buffer.get(salt);
     * 
     * byte[] digitalSignature = new byte[signature size];
     * buffer.get(digitalSignature);
     * 
     * byte[] hmacValue = new byte[HMAC size];
     * buffer.get(hmacValue);
     * 
     * // Step 2: Decrypt data using PBE
     * Cipher pbeCipher = createPBECipher(password, salt, Cipher.DECRYPT_MODE);
     * byte[] decryptedData = pbeCipher.doFinal(encryptedData);
     * 
     * ByteBuffer decryptedBuffer = ByteBuffer.wrap(decryptedData);
     * // Extract data fields (request, userID, Nonce3+1, Nonce4, udp_port)
     * 
     * // Step 3: Verify digital signature
     * Signature signature = Signature.getInstance("SHA256withECDSA");
     * signature.initVerify(clientPublicKey);
     * signature.update(decryptedData);
     * if (!signature.verify(digitalSignature)) {
     * throw new SecurityException("Digital signature verification failed!");
     * }
     * 
     * // Step 4: Verify HMAC
     * Mac hmac = Mac.getInstance("HmacSHA256");
     * hmac.init(hmacKey);
     * byte[] calculatedHmac = hmac.doFinal(decryptedData);
     * if (!MessageDigest.isEqual(hmacValue, calculatedHmac)) {
     * throw new SecurityException("HMAC verification failed!");
     * }
     * 
     * System.out.println("Message Type 3 processed successfully.");
     * }
     */

    private static Cipher createPBECipher(String password, byte[] salt, int mode) throws Exception {
        PBEKeySpec pbeKeySpec = new PBEKeySpec(password.toCharArray(), salt, 10000, 256);
        SecretKeyFactory keyFactory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        SecretKey pbeKey = keyFactory.generateSecret(pbeKeySpec);

        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(mode, new SecretKeySpec(pbeKey.getEncoded(), "AES"), new IvParameterSpec(new byte[16]));
        return cipher;
    }

    /*
     * public static byte[] generateMessageType4(
     * String requestConfirmation, String userID, byte[] nonce3Plus1, byte[] nonce4,
     * byte[] cryptoConfig,
     * PrivateKey serverPrivateKey, PublicKey clientPublicKey, SecretKey hmacKey)
     * throws Exception {
     * 
     * // Step 1: Prepare data for encryption
     * ByteArrayOutputStream dataToEncryptStream = new ByteArrayOutputStream();
     * dataToEncryptStream.write(requestConfirmation.getBytes("UTF-8"));
     * dataToEncryptStream.write(nonce4); // Nonce4+1 will be added after increment
     * dataToEncryptStream.write(nonce4); // Placeholder for Nonce4 + 1
     * dataToEncryptStream.write(cryptoConfig);
     * byte[] dataToEncrypt = dataToEncryptStream.toByteArray();
     * 
     * // Encrypt using client's public key (ECC encryption)
     * Cipher cipher = Cipher.getInstance("ECIES");
     * cipher.init(Cipher.ENCRYPT_MODE, clientPublicKey);
     * byte[] encryptedData = cipher.doFinal(dataToEncrypt);
     * 
     * // Step 2: Sign the required data
     * ByteArrayOutputStream dataToSignStream = new ByteArrayOutputStream();
     * dataToSignStream.write(requestConfirmation.getBytes("UTF-8"));
     * dataToSignStream.write(userID.getBytes("UTF-8"));
     * dataToSignStream.write(nonce3Plus1);
     * dataToSignStream.write(nonce4);
     * dataToSignStream.write(cryptoConfig);
     * byte[] dataToSign = dataToSignStream.toByteArray();
     * 
     * Signature signature = Signature.getInstance("SHA256withECDSA");
     * signature.initSign(serverPrivateKey);
     * signature.update(dataToSign);
     * byte[] digitalSignature = signature.sign();
     * 
     * // Step 3: Generate HMAC for integrity
     * Mac hmac = Mac.getInstance("HmacSHA256");
     * hmac.init(hmacKey);
     * byte[] hmacValue = hmac.doFinal(dataToEncrypt);
     * 
     * // Step 4: Construct final message
     * ByteArrayOutputStream messageStream = new ByteArrayOutputStream();
     * messageStream.write(encryptedData); // Ekpubclient
     * messageStream.write(digitalSignature); // DigitalSig
     * messageStream.write(hmacValue); // HMACkmac
     * return messageStream.toByteArray();
     * }
     */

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
        return Hex.encode(ciphertext);
    }
    
    public static String decryptPBEH(String ciphertext, byte[] key, byte[] iv) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        SecretKeySpec secretKeySpec = new SecretKeySpec(key, "AES");
        IvParameterSpec ivSpec = new IvParameterSpec(iv);
        System.out.println("Decrypting: " + Hex.decode(ciphertext));
        cipher.init(Cipher.DECRYPT_MODE, secretKeySpec, ivSpec);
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

    private byte[] computeHMAC(String msg, byte[] key) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        SecretKeySpec secretKeySpec = new SecretKeySpec(key, "HmacSHA256");
        mac.init(secretKeySpec);
        return mac.doFinal(msg.getBytes());
    }

    private boolean validateHMAC(byte[] key, byte[] message, byte[] receivedHMAC) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        byte[] computedHMAC = mac.doFinal(message);
        return MessageDigest.isEqual(computedHMAC, receivedHMAC);
    }
}
